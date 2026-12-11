#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pstream_tls.h"
#include "tls13.h"
#include "reality.h"
#include "certverify.h"
#include "roots.h"
#include "scrypto.h"
#include "vless.h"
#include "transport.h"
#include "ckcode.h"

static uint64_t pt_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int pt_is_ip(const char *host) {
    unsigned char ip[16];
    return inet_pton(AF_INET, host, ip) == 1 || inet_pton(AF_INET6, host, ip) == 1;
}

struct tls_ps {
    struct pstream base;
    struct pstream *inner;
    struct tls13 tls;
    uint64_t cur_dl;
    pstream_stop_fn cur_stop;
    void *cur_ud;
    int last_rc;
    uint8_t eof, saw_eof;
    unsigned char rx[TLS13_MAX_PLAIN];
    size_t rx_off, rx_n;
};

static ssize_t tls_ps_io_read(void *ctx, unsigned char *buf, size_t cap, int may_wait) {
    (void)may_wait;
    struct tls_ps *p = ctx;
    size_t got = 0;
    int rc = pstream_read(p->inner, buf, cap, &got, p->cur_dl, p->cur_stop, p->cur_ud);
    if (rc == PSTREAM_ETIMEOUT) { p->last_rc = rc; errno = ETIMEDOUT; return -1; }
    if (rc == PSTREAM_ECANCEL) { p->last_rc = rc; errno = ECANCELED; return -1; }
    if (rc < 0) { p->last_rc = rc; errno = EIO; return -1; }
    if (got == 0) p->saw_eof = 1;
    return (ssize_t)got;
}

static ssize_t tls_ps_io_write(void *ctx, const unsigned char *buf, size_t n) {
    struct tls_ps *p = ctx;
    int rc = pstream_write(p->inner, buf, n, p->cur_dl, p->cur_stop, p->cur_ud);
    if (rc == PSTREAM_ETIMEOUT) { p->last_rc = rc; errno = ETIMEDOUT; return -1; }
    if (rc == PSTREAM_ECANCEL) { p->last_rc = rc; errno = ECANCELED; return -1; }
    if (rc < 0) { p->last_rc = rc; errno = EIO; return -1; }
    return (ssize_t)n;
}

static const struct tls13_io g_tls_ps_io = {
    .read = tls_ps_io_read,
    .write = tls_ps_io_write,
};

static int tls_ps_write(struct pstream *s, const unsigned char *buf, size_t n, uint64_t dl_ms,
                        pstream_stop_fn stop, void *ud) {
    struct tls_ps *p = (struct tls_ps *)s;
    p->cur_dl = dl_ms;
    p->cur_stop = stop;
    p->cur_ud = ud;
    p->last_rc = 0;
    int rc = tls13_write(&p->tls, buf, n);
    if (rc == TLS13_ETIMEOUT) return PSTREAM_ETIMEOUT;
    if (rc && p->last_rc == PSTREAM_ECANCEL) return PSTREAM_ECANCEL;
    return rc;
}

static int tls_ps_read(struct pstream *s, unsigned char *buf, size_t cap, size_t *got, uint64_t dl_ms,
                       pstream_stop_fn stop, void *ud) {
    struct tls_ps *p = (struct tls_ps *)s;
    *got = 0;
    p->cur_dl = dl_ms;
    p->cur_stop = stop;
    p->cur_ud = ud;
    p->last_rc = 0;
    while (p->rx_off == p->rx_n) {
        if (p->eof) return 0;
        if (stop && stop(ud)) return PSTREAM_ECANCEL;
        if (pt_now_ms() >= dl_ms) return PSTREAM_ETIMEOUT;
        const unsigned char *body = NULL;
        size_t body_n = 0;
        p->saw_eof = 0;
        int rc = tls13_read_ref(&p->tls, &body, &body_n);
        /* Clean EOF: explicit close_notify, or transport EOF on a record boundary (no alert, no partial record). */
        if (rc == TLS13_ENOTIFY || (rc == TLS13_ECLOSED && p->saw_eof && tls13_buffered(&p->tls) == 0)) {
            p->eof = 1;
            return 0;
        }
        if (rc == TLS13_ETIMEOUT) return PSTREAM_ETIMEOUT;
        if (rc) return p->last_rc == PSTREAM_ECANCEL ? PSTREAM_ECANCEL : rc;
        if (body_n) {
            if (body_n > sizeof p->rx) return TLS13_ETOOBIG;
            memcpy(p->rx, body, body_n);
            p->rx_off = 0;
            p->rx_n = body_n;
            break;
        }
    }
    size_t avail = p->rx_n - p->rx_off;
    size_t take = avail < cap ? avail : cap;
    memcpy(buf, p->rx + p->rx_off, take);
    p->rx_off += take;
    if (p->rx_off == p->rx_n) p->rx_off = p->rx_n = 0;
    *got = take;
    return 0;
}

static void tls_ps_close(struct pstream *s) {
    struct tls_ps *p = (struct tls_ps *)s;
    tls13_free(&p->tls);
    pstream_close(p->inner);
    free(p);
}

static const struct pstream_ops g_tls_ps_ops = {
    .write = tls_ps_write,
    .read = tls_ps_read,
    .close = tls_ps_close,
};

int pstream_tls_wrap(struct pstream *inner, const char *host, uint64_t dl_ms,
                     pstream_stop_fn stop, void *ud,
                     struct pstream **out, char *why, size_t why_n) {
    *out = NULL;
    if (why_n) why[0] = 0;
    struct tls_ps *p = calloc(1, sizeof *p);
    struct reality_state *rst = calloc(1, sizeof *rst);
    unsigned char *hello = malloc(2560);
    if (!p || !rst || !hello) {
        free(p);
        free(rst);
        free(hello);
        pstream_close(inner);
        snprintf(why, why_n, "out of memory");
        ck_set(CK_LOCAL, NULL);
        return TR_EIO;
    }
    p->base.ops = &g_tls_ps_ops;
    p->inner = inner;
    p->cur_dl = dl_ms;
    p->cur_stop = stop;
    p->cur_ud = ud;

    /* TLS 1.3 only (WOLFSSL_NO_TLS12); pq=0 avoids HRR; tls13.c ignores post-handshake KeyUpdate.
     * --ca and --insecure apply to HTTPS probe targets as well. */
    struct reality_cfg cfg = {
        .sni = pt_is_ip(host) ? "" : host,
        .alpn = "http/1.1",
        .plain = 1,
        .pq = 0,
    };
    struct reality_carrier car = { .alpn_http11 = 1 };
    size_t hn = 0;
    int rc = reality_build_hello_carry(&cfg, rst, &car, hello, 2560, &hn);
    if (rc == 0) rc = pstream_write(inner, hello, hn, dl_ms, stop, ud);
    if (rc == 0) {
        struct cert_policy pol = { .insecure = vless_insecure() };
        struct tls13_auth auth = {
            .host = host,
            .roots = tls_cert_roots(),
            .policy = pol.insecure ? &pol : NULL,
            .cert_algs = reality_cert_algs(REALITY_FP_CHROME),
        };
        p->tls.io = &g_tls_ps_io;
        p->tls.io_ctx = p;
        rc = tls13_handshake_auth(&p->tls, -1, hello, hn, rst->priv, &auth);
    }
    sc_wipe(rst, sizeof *rst);
    free(rst);
    free(hello);
    if (rc != 0) {
        int ret = rc == TLS13_ETIMEOUT ? PSTREAM_ETIMEOUT
                : p->last_rc == PSTREAM_ECANCEL ? PSTREAM_ECANCEL : rc;
        if (rc == TLS13_ECERT && tls13_verify_reason()[0])
            snprintf(why, why_n, "TLS cert: %s", tls13_verify_reason());
        else if (ret == PSTREAM_ECANCEL)
            snprintf(why, why_n, "canceled");
        else if (ret == PSTREAM_ETIMEOUT)
            snprintf(why, why_n, "TLS handshake timeout");
        else
            snprintf(why, why_n, "TLS handshake failed (%d)", rc);
        /* Preserve proxy-layer ck codes (e.g. CK_DECOY, CK_H2) emitted during inner write/read. */
        struct ck cur;
        ck_get(&cur);
        if (cur.code == CK_OTHER && ret != PSTREAM_ECANCEL) {
            if (ret == PSTREAM_ETIMEOUT) ck_set(CK_TLS_TIMEOUT, NULL);
            else if (rc == TLS13_ECERT) ck_set(CK_CERT_CHAIN, NULL);
            else if (rc == TLS13_ECLOSED || rc == TLS13_EIO) ck_set(CK_TLS_CLOSED, NULL);
            else ck_set(CK_TLS, NULL);
        }
        tls_ps_close(&p->base);
        return ret;
    }
    *out = &p->base;
    return 0;
}

int pstream_open_url(const struct vless_node *node, const struct url_parts *u,
                     uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                     struct pstream **out, int *handshake_ms, uint64_t *after_open_ms,
                     char *why, size_t why_n) {
    *out = NULL;
    if (handshake_ms) *handshake_ms = -1;
    if (why_n) why[0] = 0;
    struct pstream *ps = NULL;
    int rc = pstream_open(node, u->host, u->port, dl_ms, stop, ud, &ps, handshake_ms, why, why_n);
    if (rc != 0) {
        if (why_n && !why[0]) snprintf(why, why_n, "connect failed");
        return rc;
    }
    if (after_open_ms) *after_open_ms = pt_now_ms();
    if (u->https) {
        struct pstream *tps = NULL;
        rc = pstream_tls_wrap(ps, u->host, dl_ms, stop, ud, &tps, why, why_n);
        if (rc != 0) {
            if (why_n && !why[0]) snprintf(why, why_n, "TLS failed");
            return rc;
        }
        ps = tps;
    }
    *out = ps;
    return 0;
}
