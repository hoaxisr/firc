#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>

#include "certgen.h"
#include "svcpeer.h"

static unsigned char g_leaf[2048], g_key[512];
static size_t g_leaf_n, g_key_n;
static char g_roots[4096];

int svp_init(void) {
    struct tcg_key *rk = tcg_key_new(), *lk = tcg_key_new();
    unsigned char root[2048];
    size_t root_n = 0;
    static char pem[4096];
    int rc = -1;
    wolfSSL_Init();
    if (!rk || !lk) goto out;
    if (tcg_issue(rk, "svcpeer root", NULL, 1, NULL, NULL, 0, root, sizeof root, &root_n) != 0) goto out;
    if (tcg_issue(lk, SVP_HOST, NULL, 0, rk, root, root_n, g_leaf, sizeof g_leaf, &g_leaf_n) != 0) goto out;
    if (tcg_key_der(lk, g_key, sizeof g_key, &g_key_n) != 0) goto out;
    if (tcg_der_to_pem(root, root_n, pem, sizeof pem) != 0) goto out;
    const char *dir = getenv("TMPDIR");
    if ((size_t)snprintf(g_roots, sizeof g_roots, "%s/svcpeer-XXXXXX", dir && dir[0] ? dir : "/tmp") >= sizeof g_roots)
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

const char *svp_roots(void) { return g_roots; }

void svp_done(void) {
    if (g_roots[0]) unlink(g_roots);
    g_roots[0] = 0;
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
    struct svp *p = u;
    if (p->glue) {
        static unsigned char glued[20000];
        static const unsigned char head[5] = { 23, 3, 3, 64, 0 };
        size_t all = (size_t)n + sizeof head + p->cut;
        if (all > sizeof glued) return WOLFSSL_CBIO_ERR_GENERAL;
        memset(glued, 0, sizeof glued);
        memcpy(glued, b, (size_t)n);
        memcpy(glued + n, head, sizeof head);
        p->glue = 0;
        return send(p->fd, glued, all, MSG_NOSIGNAL) == (ssize_t)all ? n : WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    ssize_t w = send(p->fd, b, (size_t)n, MSG_NOSIGNAL);
    if (w > 0) return (int)w;
    return errno == EINTR ? WOLFSSL_CBIO_ERR_ISR : WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

static void hold(int fd) {
    struct timeval none = { 0, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none);
    char b[256];
    while (read(fd, b, sizeof b) > 0) {}
}

static void *serve_plain(struct svp *s) {
    size_t got = 0;
    while (got + 1 < sizeof s->req && !strstr(s->req, "\r\n\r\n")) {
        ssize_t r = read(s->fd, s->req + got, sizeof s->req - 1 - got);
        if (r <= 0) return NULL;
        got += (size_t)r;
        s->req[got] = 0;
    }
    s->accepted = 1;
    if (!s->answer) hold(s->fd);
    else if (send(s->fd, s->answer, strlen(s->answer), MSG_NOSIGNAL) < 0) return NULL;
    return NULL;
}

static void serve_h2(struct svp *s, WOLFSSL *ssl) {
    static const char settings[9] = { 0, 0, 0, 4 };
    static unsigned char in[65536];
    unsigned char out[1024] = { 0, 0, 1, 1, 4, 0, 0, 0, 0, 0x88 };
    size_t n = 0, at = 24;
    wolfSSL_write(ssl, settings, (int)sizeof settings);
    for (;;) {
        while (at + 9 <= n && in[at + 3] != 1) at += 9 + ((size_t)in[at] << 16 | (size_t)in[at + 1] << 8 | in[at + 2]);
        if (at + 9 <= n) break;
        int r = n < sizeof in ? wolfSSL_read(ssl, in + n, (int)(sizeof in - n)) : 0;
        if (r <= 0) return;
        n += (size_t)r;
    }
    memcpy(out + 5, in + at + 5, 4);
    out[10] = 0;
    out[11] = (unsigned char)(s->h2_n >> 8);
    out[12] = (unsigned char)s->h2_n;
    memcpy(out + 15, in + at + 5, 4);
    memcpy(out + 19, s->h2, s->h2_n);
    s->glue = s->cut > 0;
    wolfSSL_write(ssl, out, (int)(19 + s->h2_n));
    hold(s->fd);
}

static void *serve_tls(struct svp *s) {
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
    wolfSSL_SetIOWriteCtx(ssl, s);
    int hybrid[] = { WOLFSSL_X25519MLKEM768 };
    if (s->tls == SVP_TLS_HYBRID && wolfSSL_set_groups(ssl, hybrid, 1) != WOLFSSL_SUCCESS) goto out;
    char offer[] = "h2,http/1.1";
    if (wolfSSL_UseALPN(ssl, offer, (unsigned)strlen(offer), WOLFSSL_ALPN_CONTINUE_ON_MISMATCH) != WOLFSSL_SUCCESS)
        goto out;
    if (wolfSSL_accept(ssl) != WOLFSSL_SUCCESS) goto out;
    s->accepted = 1;
    char *proto = NULL;
    unsigned short proto_n = 0;
    if (wolfSSL_ALPN_GetProtocol(ssl, &proto, &proto_n) == WOLFSSL_SUCCESS && proto_n < sizeof s->alpn) {
        memcpy(s->alpn, proto, proto_n);
        s->alpn[proto_n] = 0;
    }
    if (s->h2) {
        serve_h2(s, ssl);
        goto out;
    }
    if (!strcmp(s->alpn, "h2")) {
        static const char settings[9] = { 0, 0, 0, 4 };
        wolfSSL_write(ssl, settings, (int)sizeof settings);
        goto out;
    }
    size_t got = 0;
    while (got + 1 < sizeof s->req && !strstr(s->req, "\r\n\r\n")) {
        int r = wolfSSL_read(ssl, s->req + got, (int)(sizeof s->req - 1 - got));
        if (r <= 0) goto out;
        got += (size_t)r;
        s->req[got] = 0;
    }
    if (!s->answer) hold(s->fd);
    else wolfSSL_write(ssl, s->answer, (int)strlen(s->answer));
out:
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return NULL;
}

static void *serve(void *arg) {
    struct svp *s = arg;
    if (s->tls) serve_tls(s);
    else serve_plain(s);
    shutdown(s->fd, SHUT_RDWR);
    return NULL;
}

static int start(struct svp *s) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) return -1;
    struct timeval tv = { 10, 0 };
    setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    s->fd = sv[1];
    s->peer = sv[0];
    if (pthread_create(&s->th, NULL, serve, s) != 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    return s->peer;
}

int svp_start(struct svp *s, int tls, const char *answer) {
    memset(s, 0, sizeof *s);
    s->tls = tls;
    s->answer = answer;
    return start(s);
}

int svp_start_h2(struct svp *s, const unsigned char *data, size_t n, size_t cut) {
    memset(s, 0, sizeof *s);
    s->tls = 1;
    s->h2 = data;
    s->h2_n = n;
    s->cut = cut;
    return start(s);
}

void svp_join(struct svp *s) {
    shutdown(s->peer, SHUT_RDWR);
    pthread_join(s->th, NULL);
    close(s->fd);
    close(s->peer);
}

int svp_relay(int a, int b, int ms) {
    struct pollfd p[2] = { { .fd = a, .events = POLLIN }, { .fd = b, .events = POLLIN } };
    int open_a = 1, open_b = 1;
    char buf[16384];
    while (open_a && open_b) {
        int r = poll(p, 2, ms);
        if (r <= 0) return r;
        for (int i = 0; i < 2; i++) {
            if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            ssize_t n = read(p[i].fd, buf, sizeof buf);
            if (n <= 0) {
                if (i == 0) open_a = 0;
                else open_b = 0;
                continue;
            }
            if (send(p[1 - i].fd, buf, (size_t)n, MSG_NOSIGNAL) != n) return -1;
        }
    }
    return 0;
}
