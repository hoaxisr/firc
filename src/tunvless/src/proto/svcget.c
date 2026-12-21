#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "svcget.h"
#include "certverify.h"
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
