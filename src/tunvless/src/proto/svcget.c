#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "svcget.h"
#include "certverify.h"
#include "ckcode.h"
#include "reality.h"
#include "roots.h"
#include "vless.h"

#define SVC_READ_CAP 1024
#define SVC_HELLO_CAP 4096

struct svc_tls {
    struct tls13 t;
    struct reality_state rst;
    unsigned char hello[SVC_HELLO_CAP];
};

static int put_all(const struct tls13_io *io, const unsigned char *b, size_t n) {
    for (size_t o = 0; o < n;) {
        long w = io->wr(io->u, b + o, n - o);
        if (w <= 0) return -1;
        o += (size_t)w;
    }
    return 0;
}

static int plain_get(const struct tls13_io *io, const unsigned char *req, size_t req_n, unsigned char *acc,
                     size_t *acc_n, int *status, char *why, size_t why_n) {
    if (put_all(io, req, req_n)) {
        snprintf(why, why_n, "the request was not sent");
        return 0;
    }
    int pr = 0;
    while (pr == 0 && *acc_n < SVC_READ_CAP) {
        long r = io->rd(io->u, acc + *acc_n, SVC_READ_CAP - *acc_n);
        if (r <= 0) {
            snprintf(why, why_n, r == 0 ? "the service closed without a status" : r == -2 ? "no answer in time"
                                                                                       : "the stream failed");
            return 0;
        }
        *acc_n += (size_t)r;
        pr = svc_status(acc, *acc_n, status);
    }
    return pr;
}

static int tls_get(const struct vless_node *n, const struct svc_url *u, const struct tls13_io *io,
                   const unsigned char *req, size_t req_n, unsigned char *acc, size_t *acc_n, int *status, char *why,
                   size_t why_n) {
    struct svc_tls *s = calloc(1, sizeof *s);
    if (!s) {
        snprintf(why, why_n, "out of memory");
        return 0;
    }
    int pr = 0;
    size_t hello_n = 0;
    struct reality_cfg cfg = { .sni = u->t.ip_len ? "" : u->host, .fp = n->fp, .plain = 1 };
    struct cert_policy pol = { .insecure = vless_insecure() };
    struct tls13_auth auth = { .host = u->host, .roots = tls_cert_roots(),
                               .cert_algs = reality_cert_algs(reality_fp_of(n->fp)),
                               .policy = pol.insecure ? &pol : NULL };
    struct reality_carrier car = { .alpn_http11 = 1 };
    if (reality_build_hello_carry(&cfg, &s->rst, &car, s->hello, sizeof s->hello, &hello_n)) {
        snprintf(why, why_n, "cannot build the ClientHello");
        goto out;
    }
    if (s->rst.pq) auth.mlkem_dk = s->rst.mlkem_dk;
    if (put_all(io, s->hello, hello_n)) {
        snprintf(why, why_n, "the ClientHello was not sent");
        goto out;
    }
    int rc = tls13_handshake_io(&s->t, io, s->hello, hello_n, s->rst.priv, &auth);
    if (rc) {
        snprintf(why, why_n, "TLS with %s failed (%d%s%s)", u->host, rc, rc == TLS13_ECERT ? ": " : "",
                 rc == TLS13_ECERT ? tls13_verify_reason() : "");
        goto out;
    }
    if (s->t.alpn[0] && strcmp(s->t.alpn, "http/1.1")) {
        snprintf(why, why_n, "the server chose %s", s->t.alpn);
        goto out;
    }
    if ((rc = tls13_write(&s->t, req, req_n))) {
        snprintf(why, why_n, "the request was not sent (%d)", rc);
        goto out;
    }
    while (pr == 0 && *acc_n < SVC_READ_CAP) {
        const unsigned char *body = NULL;
        size_t got = 0;
        rc = tls13_read_ref(&s->t, &body, &got);
        if (rc) {
            snprintf(why, why_n, rc == TLS13_ECLOSED ? "the service closed without a status"
                                 : rc == TLS13_ETIMEOUT ? "no answer in time"
                                                        : "the TLS stream failed");
            break;
        }
        size_t k = got < SVC_READ_CAP - *acc_n ? got : SVC_READ_CAP - *acc_n;
        if (!k) continue;
        memcpy(acc + *acc_n, body, k);
        *acc_n += k;
        pr = svc_status(acc, *acc_n, status);
    }
out:
    tls13_free(&s->t);
    s->t.io = NULL;
    memset(&s->rst, 0, sizeof s->rst);
    free(s);
    return pr;
}

int svc_get_with(svc_open_fn open, const struct vless_node *n, const struct svc_url *u, int timeout_s, int *status,
                 char *why, size_t why_n) {
    *status = 0;
    if (why_n) why[0] = 0;
    unsigned char req[PROBE_REQ_CAP];
    size_t req_n = svc_request(&u->t, req, sizeof req);
    if (!req_n) {
        snprintf(why, why_n, "the request does not fit");
        return 0;
    }
    struct svc_stream st;
    memset(&st, 0, sizeof st);
    int rc = open(n, u->host, u->t.port, timeout_s, &st, why, why_n);
    if (rc < 0) return -1;
    if (rc > 0) return 0;
    unsigned char acc[SVC_READ_CAP];
    size_t acc_n = 0;
    int got = 0;
    int pr = u->t.tls ? tls_get(n, u, &st.io, req, req_n, acc, &acc_n, &got, why, why_n)
                      : plain_get(&st.io, req, req_n, acc, &acc_n, &got, why, why_n);
    int down = pr != 1 && st.node_failed && st.node_failed(st.u);
    st.close(st.u);
    if (down) return -1;
    if (pr == 1) {
        *status = got;
        snprintf(why, why_n, "%s answered %d", u->host, got);
        return svc_pass(got) ? 1 : 0;
    }
    if (pr < 0) snprintf(why, why_n, "%s did not answer HTTP", u->host);
    else if (!why[0]) snprintf(why, why_n, "no status in %d bytes", (int)acc_n);
    return 0;
}

static uint64_t svc_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void ck_if_other(enum ck_code code, const char *arg) {
    struct ck cur;
    ck_get(&cur);
    if (cur.code == CK_OTHER) ck_set(code, arg);
}

static void far_failed(struct svc_stream *out, enum ck_code code, const char *arg, enum ck_code far) {
    struct ck cur;
    ck_get(&cur);
    if (cur.code != CK_OTHER) return;
    ck_set(code, arg);
    out->far = far;
}

static int is_ip_literal(const char *host) {
    unsigned char buf[16];
    return inet_pton(AF_INET, host, buf) == 1 || inet_pton(AF_INET6, host, buf) == 1;
}

struct svc_tls_wrap {
    struct svc_stream base;
    struct tls13_io raw_io;
    struct tls13 t;
    struct reality_state rst;
    unsigned char hello[SVC_HELLO_CAP];
    const unsigned char *buf;
    size_t buf_n, buf_off;
    int saw_eof, cancelled;
};

static long wrap_raw_rd(void *u, unsigned char *b, size_t cap) {
    struct svc_tls_wrap *s = u;
    long r = s->base.io.rd(s->base.io.u, b, cap);
    if (r == 0) s->saw_eof = 1;
    else if (r == SVC_ECANCEL) s->cancelled = 1;
    return r;
}

static long wrap_raw_wr(void *u, const unsigned char *b, size_t n) {
    struct svc_tls_wrap *s = u;
    long w = s->base.io.wr(s->base.io.u, b, n);
    if (w == SVC_ECANCEL) s->cancelled = 1;
    return w;
}

static int put_all_ex(const struct tls13_io *io, const unsigned char *b, size_t n) {
    for (size_t o = 0; o < n;) {
        long w = io->wr(io->u, b + o, n - o);
        if (w <= 0) return w == SVC_ECANCEL ? SVC_ECANCEL : w == SVC_ETIMEOUT ? SVC_ETIMEOUT : -1;
        o += (size_t)w;
    }
    return 0;
}

static long tls_wrap_rd(void *u, unsigned char *b, size_t cap) {
    struct svc_tls_wrap *s = u;
    if (s->buf_off < s->buf_n) {
        size_t k = s->buf_n - s->buf_off < cap ? s->buf_n - s->buf_off : cap;
        memcpy(b, s->buf + s->buf_off, k);
        s->buf_off += k;
        return (long)k;
    }
    for (;;) {
        if (s->base.stop && s->base.stop(s->base.stop_u)) return SVC_ECANCEL;
        const unsigned char *body = NULL;
        size_t got = 0;
        int rc = tls13_read_ref(&s->t, &body, &got);
        if (rc == 0) {
            if (!got) continue;
            size_t k = got < cap ? got : cap;
            memcpy(b, body, k);
            if (k < got) {
                s->buf = body;
                s->buf_n = got;
                s->buf_off = k;
            }
            return (long)k;
        }
        if (rc == TLS13_ENOTIFY) return 0;
        if (rc == TLS13_ECLOSED) return (s->saw_eof && tls13_buffered(&s->t) == 0) ? 0 : -1;
        if (s->cancelled) return SVC_ECANCEL;
        if (rc == TLS13_ETIMEOUT) return SVC_ETIMEOUT;
        return -1;
    }
}

static long tls_wrap_wr(void *u, const unsigned char *b, size_t n) {
    struct svc_tls_wrap *s = u;
    if (s->base.stop && s->base.stop(s->base.stop_u)) return SVC_ECANCEL;
    int rc = tls13_write(&s->t, b, n);
    if (rc == 0) return (long)n;
    if (s->cancelled) return SVC_ECANCEL;
    if (rc == TLS13_ETIMEOUT) return SVC_ETIMEOUT;
    return -1;
}

static void tls_wrap_close(void *u) {
    struct svc_tls_wrap *s = u;
    tls13_free(&s->t);
    s->t.io = NULL;
    memset(&s->rst, 0, sizeof s->rst);
    if (s->base.close) s->base.close(s->base.u);
    free(s);
}

static int tls_wrap_failed(void *u) {
    struct svc_tls_wrap *s = u;
    return s->base.node_failed && s->base.node_failed(s->base.u);
}

static size_t tls_wrap_unread(void *u) {
    struct svc_tls_wrap *s = u;
    size_t n = s->buf_n - s->buf_off + tls13_buffered(&s->t);
    return n + (s->base.unread ? s->base.unread(s->base.u) : 0);
}

int svc_open_url_with(svc_open_ex_fn open, const struct vless_node *n, const char *host, uint16_t port, int https,
                      uint64_t dl_ms, svc_stop_fn stop, void *stop_u, struct svc_stream *out,
                      int *hs_ms, uint64_t *after_open_ms, char *why, size_t why_n) {
    memset(out, 0, sizeof *out);
    if (hs_ms) *hs_ms = -1;
    if (after_open_ms) *after_open_ms = 0;
    if (why_n) why[0] = 0;
    if (stop && stop(stop_u)) {
        snprintf(why, why_n, "canceled");
        return SVC_ECANCEL;
    }
    struct svc_stream raw;
    memset(&raw, 0, sizeof raw);
    int rc = open(n, host, port, dl_ms, stop, stop_u, hs_ms, &raw, why, why_n);
    if (rc) return rc > 0 ? -1 : rc;
    uint64_t opened = svc_now_ms();
    if (after_open_ms) *after_open_ms = opened;
    if (!https) {
        *out = raw;
        return 0;
    }
    if (stop && stop(stop_u)) {
        if (raw.close) raw.close(raw.u);
        snprintf(why, why_n, "canceled");
        return SVC_ECANCEL;
    }
    struct svc_tls_wrap *s = calloc(1, sizeof *s);
    if (!s) {
        if (raw.close) raw.close(raw.u);
        snprintf(why, why_n, "out of memory");
        ck_if_other(CK_LOCAL, NULL);
        return -1;
    }
    s->base = raw;
    s->raw_io = (struct tls13_io){ .rd = wrap_raw_rd, .wr = wrap_raw_wr, .u = s };
    struct reality_cfg cfg = { .sni = is_ip_literal(host) ? "" : host, .fp = n->fp, .plain = 1 };
    struct cert_policy pol = { .insecure = vless_insecure() };
    struct tls13_auth auth = { .host = host, .roots = tls_cert_roots(),
                               .cert_algs = reality_cert_algs(reality_fp_of(n->fp)),
                               .policy = pol.insecure ? &pol : NULL };
    struct reality_carrier car = { .alpn_http11 = 1 };
    size_t hello_n = 0;
    if (reality_build_hello_carry(&cfg, &s->rst, &car, s->hello, sizeof s->hello, &hello_n)) {
        snprintf(why, why_n, "cannot build the ClientHello");
        ck_if_other(CK_LOCAL, NULL);
        rc = -1;
        goto fail;
    }
    if (s->rst.pq) auth.mlkem_dk = s->rst.mlkem_dk;
    rc = put_all_ex(&s->raw_io, s->hello, hello_n);
    if (rc) {
        if (s->cancelled) rc = SVC_ECANCEL;
        if (rc == SVC_ECANCEL) snprintf(why, why_n, "canceled");
        else if (rc == SVC_ETIMEOUT) {
            snprintf(why, why_n, "timeout sending ClientHello");
            far_failed(out, CK_TLS_TIMEOUT, NULL, CK_BW_NO_ANSWER);
        } else {
            snprintf(why, why_n, "the ClientHello was not sent");
            far_failed(out, CK_TLS_CLOSED, NULL, CK_BW_NO_ANSWER);
        }
        goto fail;
    }
    rc = tls13_handshake_io(&s->t, &s->raw_io, s->hello, hello_n, s->rst.priv, &auth);
    if (rc) {
        if (s->cancelled) {
            snprintf(why, why_n, "canceled");
            rc = SVC_ECANCEL;
            goto fail;
        }
        if (rc == TLS13_ETIMEOUT) {
            snprintf(why, why_n, "TLS handshake timeout");
            far_failed(out, CK_TLS_TIMEOUT, NULL, CK_BW_NO_ANSWER);
            rc = SVC_ETIMEOUT;
            goto fail;
        }
        if (rc == TLS13_ECERT) {
            snprintf(why, why_n, "TLS with %s failed: %s", host, tls13_verify_reason());
            far_failed(out, CK_CERT_CHAIN, tls13_verify_reason(), CK_BW_TLS);
        } else if (rc == TLS13_ECLOSED) {
            snprintf(why, why_n, "TLS with %s closed", host);
            far_failed(out, CK_TLS_CLOSED, NULL, CK_BW_NO_ANSWER);
        } else {
            snprintf(why, why_n, "TLS with %s failed (%d)", host, rc);
            far_failed(out, CK_TLS, NULL, rc == TLS13_EIO ? CK_BW_NO_ANSWER : CK_BW_TLS);
        }
        rc = -1;
        goto fail;
    }
    if (s->t.alpn[0] && strcmp(s->t.alpn, "http/1.1")) {
        snprintf(why, why_n, "the server chose %s", s->t.alpn);
        far_failed(out, CK_CHECK_URL_NO_TLS, NULL, CK_BW_TLS);
        rc = -1;
        goto fail;
    }
    out->io = (struct tls13_io){ .rd = tls_wrap_rd, .wr = tls_wrap_wr, .u = s };
    out->close = tls_wrap_close;
    out->node_failed = tls_wrap_failed;
    out->unread = tls_wrap_unread;
    out->u = s;
    out->stop = stop;
    out->stop_u = stop_u;
    return 0;
fail:
    tls_wrap_close(s);
    return rc;
}
