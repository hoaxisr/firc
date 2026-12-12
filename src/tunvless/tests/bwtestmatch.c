#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>

#include "bwtest.h"
#include "pstream_tls.h"
#include "roots.h"
#include "certgen.h"
#include "psloop.h"
#include "unit.h"

static unsigned g_tx = 1;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t now_ms(void) { return now_ns() / 1000000ull; }

static unsigned char g_ca[2048], g_leaf[2048], g_key[512];
static size_t g_ca_n, g_leaf_n, g_key_n;
static char g_roots[64];

static int certs_make(void) {
    struct tcg_key *ck = tcg_key_new(), *lk = tcg_key_new();
    if (!ck || !lk) { tcg_key_free(ck); tcg_key_free(lk); return -1; }
    char pem[4096];
    int ok = tcg_issue(ck, "bw-ca", NULL, 1, NULL, NULL, 0, g_ca, sizeof g_ca, &g_ca_n) == 0 &&
             tcg_issue(lk, "dl.test", NULL, 0, ck, g_ca, g_ca_n, g_leaf, sizeof g_leaf, &g_leaf_n) == 0 &&
             tcg_key_der(lk, g_key, sizeof g_key, &g_key_n) == 0 &&
             tcg_der_to_pem(g_ca, g_ca_n, pem, sizeof pem) == 0;
    tcg_key_free(ck);
    tcg_key_free(lk);
    if (!ok) return -1;
    snprintf(g_roots, sizeof g_roots, "/tmp/bwtestmatch-ca-XXXXXX");
    int fd = mkstemp(g_roots);
    if (fd < 0) return -1;
    size_t n = strlen(pem);
    ssize_t w = write(fd, pem, n);
    close(fd);
    if (w != (ssize_t)n) return -1;
    tls_set_cert_roots(g_roots);
    return 0;
}

enum bw_mode {
    BM_CL_KEEPALIVE,
    BM_206_RANGE,
    BM_CHUNKED,
    BM_CL_TRUNC,
    BM_CHUNKED_TRUNC,
    BM_CHUNKED_NO_CRLF,
    BM_302,
    BM_429,
    BM_SMALL,
    BM_TIMEOUT_PARTIAL,
    BM_SLOW_CANCEL,
};

struct bw_srv {
    int lfd;
    uint16_t port;
    enum bw_mode mode;
    char req[1024];
    pthread_t th;
};

static int send_all(int fd, const void *d, size_t n) {
    const unsigned char *p = d;
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static void *bw_srv_run(void *arg) {
    struct bw_srv *s = arg;
    int fd = accept(s->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    size_t off = 0;
    while (off + 1 < sizeof s->req) {
        ssize_t r = recv(fd, s->req + off, sizeof(s->req) - 1 - off, 0);
        if (r <= 0) break;
        off += (size_t)r;
        s->req[off] = 0;
        if (strstr(s->req, "\r\n\r\n")) break;
    }
    unsigned char blk[16384];
    memset(blk, 0x5a, sizeof blk);

    if (s->mode == BM_CL_KEEPALIVE) {
        const size_t total = 2u * 1024u * 1024u;
        char hdr[256];
        int hn = snprintf(hdr, sizeof hdr,
                          "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: keep-alive\r\n\r\n", total);
        send_all(fd, hdr, (size_t)hn);
        for (size_t left = total; left; left -= sizeof blk)
            if (send_all(fd, blk, left < sizeof blk ? left : sizeof blk) != 0) break;
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        (void)poll(&pf, 1, (int)(2000u * g_tx));
    } else if (s->mode == BM_206_RANGE) {
        const size_t total = 2u * 1024u * 1024u;
        char hdr[256];
        int hn = snprintf(hdr, sizeof hdr,
                          "HTTP/1.1 206 Partial Content\r\nContent-Length: %zu\r\n\r\n", total);
        send_all(fd, hdr, (size_t)hn);
        for (size_t left = total; left; left -= sizeof blk)
            if (send_all(fd, blk, left < sizeof blk ? left : sizeof blk) != 0) break;
    } else if (s->mode == BM_CHUNKED) {
        static const char hdr[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        send_all(fd, hdr, sizeof(hdr) - 1);
        for (int i = 0; i < 128; i++) {
            static const char ch[] = "4000;ext=1\r\n";
            if (send_all(fd, ch, sizeof(ch) - 1) != 0) break;
            if (send_all(fd, blk, sizeof blk) != 0) break;
            if (send_all(fd, "\r\n", 2) != 0) break;
        }
        (void)send_all(fd, "0\r\n\r\n", 5);
    } else if (s->mode == BM_CL_TRUNC) {
        char hdr[160];
        int hn = snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n",
                          4u * 1024u * 1024u);
        send_all(fd, hdr, (size_t)hn);
        for (size_t i = 0; i < 96; i++)
            if (send_all(fd, blk, sizeof blk) != 0) break;
    } else if (s->mode == BM_CHUNKED_TRUNC || s->mode == BM_CHUNKED_NO_CRLF) {
        static const char hdr[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        send_all(fd, hdr, sizeof(hdr) - 1);
        for (size_t i = 0; i < 96; i++) {
            static const char ch[] = "4000\r\n";
            if (send_all(fd, ch, sizeof(ch) - 1) != 0 ||
                send_all(fd, blk, sizeof blk) != 0 ||
                send_all(fd, "\r\n", 2) != 0) break;
        }
        if (s->mode == BM_CHUNKED_NO_CRLF)
            (void)send_all(fd, "0\r\n", 3);
    } else if (s->mode == BM_302) {
        static const char r[] = "HTTP/1.1 302 Found\r\nLocation: https://other.test/bin\r\n\r\n";
        (void)send_all(fd, r, sizeof(r) - 1);
    } else if (s->mode == BM_429) {
        static const char r[] = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\n";
        (void)send_all(fd, r, sizeof(r) - 1);
    } else if (s->mode == BM_SMALL) {
        const size_t total = 512u * 1024u;
        char hdr[128];
        int hn = snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", total);
        send_all(fd, hdr, (size_t)hn);
        for (size_t left = total; left; left -= sizeof blk)
            if (send_all(fd, blk, left < sizeof blk ? left : sizeof blk) != 0) break;
    } else if (s->mode == BM_TIMEOUT_PARTIAL) {
        static const char hdr[] = "HTTP/1.1 200 OK\r\n\r\n";
        send_all(fd, hdr, sizeof(hdr) - 1);
        for (int i = 0; i < 96; i++)
            if (send_all(fd, blk, sizeof blk) != 0) break;
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        (void)poll(&pf, 1, (int)(2000u * g_tx));
    } else if (s->mode == BM_SLOW_CANCEL) {
        static const char hdr[] = "HTTP/1.1 200 OK\r\n\r\n";
        send_all(fd, hdr, sizeof(hdr) - 1);
        for (int i = 0; i < 128; i++) {
            if (send_all(fd, blk, sizeof blk) != 0) break;
            usleep(20000);
        }
    }
    close(fd);
    return NULL;
}

static int run_bw(enum bw_mode mode, uint64_t max_bytes, int timeout_ms,
                  pstream_stop_fn stop, void *ud, struct pool_bw_sample *out,
                  char *req_out, size_t req_cap, uint64_t *elapsed_ms) {
    struct bw_srv srv = { .lfd = -1, .mode = mode };
    srv.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t slen = sizeof sa;
    if (bind(srv.lfd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        listen(srv.lfd, 4) != 0 ||
        getsockname(srv.lfd, (struct sockaddr *)&sa, &slen) != 0) {
        close(srv.lfd);
        return -99;
    }
    srv.port = ntohs(sa.sin_port);
    pthread_create(&srv.th, NULL, bw_srv_run, &srv);

    struct url_parts u;
    char raw[128], why[128];
    snprintf(raw, sizeof raw, "http://127.0.0.1:%u/sample.bin", srv.port);
    urlcheck_parse(raw, &u, why, sizeof why);

    uint64_t t0 = now_ns();
    uint64_t m0 = now_ms();
    struct pstream *ps = psloop_dial(srv.port);
    int rc = bwtest_http(ps, &u, max_bytes, t0, m0 + (uint64_t)timeout_ms, stop, ud, out);
    uint64_t dt = now_ms() - m0;
    pstream_close(ps);
    pthread_join(srv.th, NULL);
    close(srv.lfd);
    if (req_out && req_cap) snprintf(req_out, req_cap, "%s", srv.req);
    if (elapsed_ms) *elapsed_ms = dt;
    return rc;
}

static int stop_after(void *ud) { return now_ms() >= *(uint64_t *)ud; }

static int ws_recv_cb(WOLFSSL *ssl, char *buf, int sz, void *ctx) {
    (void)ssl;
    int fd = *(int *)ctx;
    ssize_t r = recv(fd, buf, (size_t)sz, 0);
    if (r == 0) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (r < 0) return errno == EINTR ? WOLFSSL_CBIO_ERR_WANT_READ : WOLFSSL_CBIO_ERR_GENERAL;
    return (int)r;
}

static int ws_send_cb(WOLFSSL *ssl, char *buf, int sz, void *ctx) {
    (void)ssl;
    int fd = *(int *)ctx;
    ssize_t w = send(fd, buf, (size_t)sz, MSG_NOSIGNAL);
    if (w <= 0) return errno == EINTR ? WOLFSSL_CBIO_ERR_WANT_WRITE : WOLFSSL_CBIO_ERR_GENERAL;
    return (int)w;
}

struct tls_bw_srv { int lfd; uint16_t port; int no_cl; pthread_t th; };

static void *tls_bw_run(void *arg) {
    struct tls_bw_srv *s = arg;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx) return NULL;
    wolfSSL_CTX_SetIORecv(ctx, ws_recv_cb);
    wolfSSL_CTX_SetIOSend(ctx, ws_send_cb);
    wolfSSL_CTX_use_certificate_buffer(ctx, g_leaf, (long)g_leaf_n, WOLFSSL_FILETYPE_ASN1);
    wolfSSL_CTX_use_PrivateKey_buffer(ctx, g_key, (long)g_key_n, WOLFSSL_FILETYPE_ASN1);
    int fd = accept(s->lfd, NULL, NULL);
    if (fd >= 0) {
        WOLFSSL *ssl = wolfSSL_new(ctx);
        if (ssl) {
            wolfSSL_SetIOReadCtx(ssl, &fd);
            wolfSSL_SetIOWriteCtx(ssl, &fd);
            if (wolfSSL_accept(ssl) == WOLFSSL_SUCCESS) {
                char req[512];
                if (wolfSSL_read(ssl, req, (int)sizeof(req) - 1) > 0) {
                    const size_t total = 2u * 1024u * 1024u;
                    char hdr[160];
                    int hn = s->no_cl
                        ? snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                        : snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", total);
                    (void)wolfSSL_write(ssl, hdr, hn);
                    unsigned char blk[16384];
                    memset(blk, 0x33, sizeof blk);
                    for (size_t left = total; left; left -= sizeof blk)
                        if (wolfSSL_write(ssl, blk, (int)(left < sizeof blk ? left : sizeof blk)) <= 0) break;
                }
            }
            wolfSSL_free(ssl);
        }
        close(fd);
    }
    wolfSSL_CTX_free(ctx);
    return NULL;
}

static void t_bw_http(void) {
    struct pool_bw_sample s;
    char req[1024] = "";
    uint64_t dt = 0;

    int rc = run_bw(BM_CL_KEEPALIVE, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, req, sizeof req, &dt);
    check("bw CL < max_bytes keep-alive: succeeds", 0, rc);
    check("  downloaded exact 2 MiB", (long)(2u * 1024u * 1024u), (long)s.bytes);
    check("  stopped at Content-Length without hanging", 1, dt < 800ull * g_tx);
    check("  mbps > 0", 1, s.mbps > 0.0);

    rc = run_bw(BM_206_RANGE, 4ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, req, sizeof req, &dt);
    check("bw 206 Partial Content: succeeds", 0, rc);
    check("  sent Range header", 1, strstr(req, "Range: bytes=0-4194303\r\n") != NULL);
    check("  sent Accept-Encoding: identity", 1, strstr(req, "Accept-Encoding: identity\r\n") != NULL);

    rc = run_bw(BM_CHUNKED, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw chunked 2 MiB: succeeds", 0, rc);
    check("  decoded exact 2 MiB", (long)(2u * 1024u * 1024u), (long)s.bytes);

    rc = run_bw(BM_CL_TRUNC, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw Content-Length truncation on clean EOF: rejected", 1, rc != 0);
    check_str("  why is incomplete download", "incomplete download", s.why);

    rc = run_bw(BM_CHUNKED_TRUNC, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw chunked truncation on clean EOF: rejected", 1, rc != 0);
    check_str("  why is incomplete download", "incomplete download", s.why);

    rc = run_bw(BM_CHUNKED_NO_CRLF, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw chunked missing final CRLF on clean EOF: rejected", 1, rc != 0);
    check_str("  why is incomplete download", "incomplete download", s.why);

    rc = run_bw(BM_302, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw 302 redirect: rejected", 1, rc != 0);
    check_str("  why is HTTP status 302", "HTTP status 302", s.why);

    rc = run_bw(BM_429, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw 429: rejected with rate_limited", 1, rc != 0 && s.rate_limited == 1);
    check_str("  why is HTTP status 429", "HTTP status 429", s.why);

    rc = run_bw(BM_SMALL, 32ull * 1024 * 1024, (int)(3000u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw < 1 MiB: incomplete download", 1, rc != 0);
    check_str("  why is incomplete download", "incomplete download", s.why);

    rc = run_bw(BM_TIMEOUT_PARTIAL, 32ull * 1024 * 1024, (int)(350u * g_tx), NULL, NULL, &s, NULL, 0, &dt);
    check("bw timeout after >= 1 MiB: succeeds with measured speed", 0, rc);
    check("  bytes in [1 MiB..1.5 MiB] and mbps > 0", 1,
          s.bytes >= 1024u * 1024u && s.bytes <= 96u * 16384u && s.mbps > 0.0);

    uint64_t stop_at = now_ms() + 80ull * g_tx;
    rc = run_bw(BM_SLOW_CANCEL, 32ull * 1024 * 1024, (int)(5000u * g_tx), stop_after, &stop_at, &s, NULL, 0, &dt);
    check("bw stop callback: canceled promptly", 1, rc == PSTREAM_ECANCEL && dt < 600ull * g_tx);
    check_str("  why is incomplete download", "incomplete download", s.why);
}

static void t_bw_https(void) {
    struct tls_bw_srv ts = { .lfd = -1 };
    ts.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t slen = sizeof sa;
    int ok = bind(ts.lfd, (struct sockaddr *)&sa, sizeof sa) == 0 &&
             listen(ts.lfd, 4) == 0 &&
             getsockname(ts.lfd, (struct sockaddr *)&sa, &slen) == 0;
    check("bw https server starts", 1, ok);
    ts.port = ntohs(sa.sin_port);
    pthread_create(&ts.th, NULL, tls_bw_run, &ts);

    struct pstream *raw = psloop_dial(ts.port), *tls = NULL;
    char why[128] = "";
    uint64_t t0 = now_ns();
    uint64_t dl = now_ms() + 5000ull * g_tx;
    int rc = pstream_tls_wrap(raw, "dl.test", dl, NULL, NULL, &tls, why, sizeof why);
    check("bw https: TLS 1.3 handshake verified", 0, rc);
    if (rc == 0) {
        struct url_parts u;
        struct pool_bw_sample s;
        urlcheck_parse("https://dl.test/sample.bin", &u, why, sizeof why);
        rc = bwtest_http(tls, &u, 32ull * 1024 * 1024, t0, dl, NULL, NULL, &s);
        pstream_close(tls);
        check("bw https: 2 MiB download succeeds", 0, rc);
        check("  downloaded 2 MiB and mbps > 0", 1, s.bytes == 2u * 1024u * 1024u && s.mbps > 0.0);
    }
    pthread_join(ts.th, NULL);
    close(ts.lfd);

    /* HTTPS origin without Content-Length closing TCP cleanly without close_notify. */
    struct tls_bw_srv ts2 = { .lfd = -1, .no_cl = 1 };
    ts2.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    slen = sizeof sa;
    ok = bind(ts2.lfd, (struct sockaddr *)&sa, sizeof sa) == 0 &&
         listen(ts2.lfd, 4) == 0 &&
         getsockname(ts2.lfd, (struct sockaddr *)&sa, &slen) == 0;
    check("bw https raw-eof server starts", 1, ok);
    ts2.port = ntohs(sa.sin_port);
    pthread_create(&ts2.th, NULL, tls_bw_run, &ts2);
    raw = psloop_dial(ts2.port);
    tls = NULL;
    t0 = now_ns();
    dl = now_ms() + 5000ull * g_tx;
    rc = pstream_tls_wrap(raw, "dl.test", dl, NULL, NULL, &tls, why, sizeof why);
    check("bw https raw-eof: wrap ok", 0, rc);
    if (rc == 0) {
        struct url_parts u;
        struct pool_bw_sample s;
        urlcheck_parse("https://dl.test/eof.bin", &u, why, sizeof why);
        rc = bwtest_http(tls, &u, 32ull * 1024 * 1024, t0, dl, NULL, NULL, &s);
        pstream_close(tls);
        check("bw https raw-eof: 2 MiB download succeeds without close_notify", 0, rc);
        check("  downloaded 2 MiB", (long)(2u * 1024u * 1024u), (long)s.bytes);
    }
    pthread_join(ts2.th, NULL);
    close(ts2.lfd);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    const char *tx = getenv("QC_TEST_TIME_X");
    if (tx && atoi(tx) > 0) {
        int v = atoi(tx);
        g_tx = (unsigned)(v > 16 ? 16 : v);
    }
    if (certs_make() != 0) { fprintf(stderr, "certs_make failed\n"); return 1; }
    t_bw_http();
    t_bw_https();
    if (g_roots[0]) unlink(g_roots);
    return unit_done("bwtestmatch");
}
