#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <time.h>

#include "hy2check.h"
#include "hy2node.h"
#include "hy2run.h"
#include "client.h"
#include "svcget.h"

struct pr {
    struct hy2c *c;
    const struct probe_target *tg;
    const char *fp;
    int ready, closed, open, ended, refused, got, over;
    uint8_t rx[16];
    uint8_t *buf;
    size_t buf_n, buf_off, buf_cap;
    size_t rx_n;
    int64_t sid;
    uint64_t t_ready, t_sent, t_byte;
    char why[160], msg[128];
    struct ck ck;
};

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static int ms_of(uint64_t ns) { return (int)(ns / 1000000u); }

static void p_ready(void *u, uint64_t rx, int udp) {
    struct pr *p = u;
    (void)rx;
    (void)udp;
    p->ready = 1;
    p->t_ready = now_ns();
}

static void p_data(void *u, int64_t sid, const uint8_t *d, size_t n, int fin) {
    struct pr *p = u;
    (void)fin;
    if (!p->open || sid != p->sid || !n) return;
    if (!p->got) p->t_byte = now_ns();
    p->got = 1;
    if (p->buf) {
        if (n > p->buf_cap - p->buf_n) {
            p->over = 1;
            return;
        }
        memcpy(p->buf + p->buf_n, d, n);
        p->buf_n += n;
        return;
    }
    size_t k = n < sizeof p->rx - p->rx_n ? n : sizeof p->rx - p->rx_n;
    memcpy(p->rx + p->rx_n, d, k);
    p->rx_n += k;
}

static void p_sid(void *u, int64_t sid) { (void)u; (void)sid; }

static void p_none(void *u) { (void)u; }

static void p_refused(void *u, int64_t sid, const char *msg) {
    struct pr *p = u;
    if (!p->open || sid != p->sid) return;
    p->refused = 1;
    snprintf(p->msg, sizeof p->msg, "%s", msg ? msg : "");
}

static void p_sclose(void *u, int64_t sid, int how) {
    struct pr *p = u;
    (void)how;
    if (p->open && sid == p->sid) p->ended = 1;
}

static void p_udp(void *u, uint32_t s, const char *a, size_t an, const uint8_t *d, size_t n) {
    (void)u; (void)s; (void)a; (void)an; (void)d; (void)n;
}

static void p_closed(void *u, int reason, const char *why) {
    struct pr *p = u;
    (void)reason;
    p->closed = 1;
    snprintf(p->why, sizeof p->why, "%s", why && why[0] ? why : "the connection closed");
}

static void closed_ck(struct pr *p) {
    if (hy2c_fail_ck(p->c, &p->ck)) return;
    int t = hy2c_tls_code(p->c);
    if (t) {
        ck_fill(&p->ck, (enum ck_code)t, NULL);
    } else if (hy2c_by_peer(p->c)) {
        char a[64];
        hy2c_peer_reason(p->c, a, sizeof a);
        ck_fill(&p->ck, CK_QUIC_CLOSED, a);
    } else {
        ck_fill(&p->ck, CK_QUIC, NULL);
    }
}

static const struct hy2c_ops g_ops = {
    .on_ready = p_ready,
    .on_stream_data = p_data,
    .on_stream_writable = p_sid,
    .on_streams_open = p_none,
    .on_stream_refused = p_refused,
    .on_stream_close = p_sclose,
    .on_udp = p_udp,
    .on_closed = p_closed,
};

static int ready_step(void *u) { return ((struct pr *)u)->ready; }

static int heard(struct hy2c *c) {
    struct qc_stats st;
    hy2c_stats(c, &st);
    return st.pkt_recv > 0;
}

static int target_step(void *u) {
    struct pr *p = u;
    if (!p->open) {
        int rc = hy2c_tcp_open(p->c, p->tg->host, p->tg->port, &p->sid);
        if (rc == QC_EAGAIN) return 0;
        if (rc != 0) return 2;
        p->open = 1;
        uint8_t get[PROBE_REQ_CAP];
        size_t n = probe_request(p->tg, p->fp, get, sizeof get);
        if (!n) return 3;
        ssize_t w = hy2c_tcp_send(p->c, p->sid, get, n);
        p->t_sent = now_ns();
        if (w != (ssize_t)n) return 2;
    }
    if (p->rx_n >= probe_verdict_min(p->tg)) return 1;
    if (p->ended || p->refused) return p->rx_n ? 1 : 2;
    return 0;
}

static int targets(struct pr *p, const struct probe_target *tg, size_t count, uint64_t end, char *why,
                   size_t why_n, int *ttfb_ms, size_t *which) {
    int rc = HY2_RUN_TIMEOUT;
    for (size_t k = 0; k < count; k++) {
        uint64_t now = now_ns();
        uint64_t until = k + 1 < count && end > now ? now + (end - now) / 2 : end;
        p->tg = &tg[k];
        p->open = p->ended = p->refused = p->got = 0;
        p->rx_n = 0;
        *which = k;
        int r = target_step(p);
        if (r == 0) r = hy2_run(p->c, until, target_step, p, NULL);
        if (r == 3) {
            snprintf(why, why_n, "the check request does not fit");
            ck_set(CK_LOCAL, NULL);
            rc = HY2_ECHECK;
        } else if (r == 1 || (p->rx_n && !p->closed)) {
            if (ttfb_ms) *ttfb_ms = ms_of(p->t_byte - p->t_sent);
            if (probe_verdict(&tg[k], p->rx, p->rx_n, why, why_n) == 0) {
                snprintf(why, why_n, "ok, %s answered", tg[k].host);
                return 0;
            }
            rc = HY2_ECHECK;
        }
        if (p->open && !p->ended && !p->closed) hy2c_tcp_close(p->c, p->sid);
        if (p->closed) {
            snprintf(why, why_n, "%s", p->why);
            closed_ck(p);
            ck_set(p->ck.code, p->ck.arg);
            return HY2_RUN_CLOSED;
        }
        if (rc == HY2_ECHECK && (r == 3 || p->rx_n)) continue;
        rc = HY2_RUN_TIMEOUT;
        if (p->refused) {
            snprintf(why, why_n, "%s refused: %s", tg[k].host, p->msg[0] ? p->msg : "no reason given");
            ck_set(CK_TARGET_UNREACHABLE, p->msg);
        } else if (p->ended) {
            snprintf(why, why_n, "%s ended the stream with no data", tg[k].host);
            ck_set(CK_TARGET_NO_DATA, NULL);
        } else {
            snprintf(why, why_n, "the node relayed no data from %s", tg[k].host);
            ck_set(CK_TARGET_NO_DATA, NULL);
        }
    }
    return rc;
}

struct hfb { struct pr *p; uint64_t end; int *ttfb_ms; };

static int hy2_builtin(void *u, char *why, size_t why_n, size_t *which) {
    struct hfb *f = u;
    return targets(f->p, PROBE_TARGETS, sizeof PROBE_TARGETS / sizeof PROBE_TARGETS[0], f->end, why, why_n,
                   f->ttfb_ms, which);
}

static int up(const struct vless_node *n, int timeout_s, uint64_t end, struct pr *p, struct hy2_nodecfg *cfg,
              char *why, size_t why_n) {
    for (unsigned i = 0;; i++) {
        int count = hy2_nodecfg(n, i, cfg);
        if (count < 0) {
            if (count == HY2_ENOADDR) {
                snprintf(why, why_n, "%s does not resolve", n->host);
                ck_set(CK_DNS, NULL);
            } else if (count == HY2_EPIN) {
                snprintf(why, why_n, "pinSHA256: not a hex SHA-256");
                ck_set(CK_BAD_LINK, "pinSHA256");
            } else {
                snprintf(why, why_n, "out of memory");
                ck_set(CK_LOCAL, NULL);
            }
            return count;
        }
        cfg->c.qc.keepalive_ms = 0;
        cfg->c.qc.hop_mode = 0;
        memset(p, 0, sizeof *p);
        p->fp = n->fp;
        uint64_t hear = now_ns() + (uint64_t)HY2_ANSWER_MS * 1000000u;
        int rc = hy2c_open(&cfg->c, &g_ops, p, &p->c);
        if (rc == 0) {
            rc = hy2_run(p->c, hear < end ? hear : end, ready_step, p, NULL);
            int silent = rc == HY2_RUN_TIMEOUT && !heard(p->c);
            if (silent && n->ports[0])
                snprintf(p->why, sizeof p->why, "no answer from %s on port %u", cfg->ip, (unsigned)cfg->c.qc.port);
            else if (silent) snprintf(p->why, sizeof p->why, "no answer from %s", cfg->ip);
            else if (rc == HY2_RUN_TIMEOUT) rc = hy2_run(p->c, end, ready_step, p, NULL);
            if (silent) ck_fill_int(&p->ck, CK_HY2_NO_ANSWER, cfg->c.qc.port);
            else if (p->closed) closed_ck(p);
            if (rc == QC_ESOCK) {
                snprintf(p->why, sizeof p->why, "cannot watch the socket to %s", cfg->ip);
                ck_fill(&p->ck, CK_LOCAL, NULL);
            }
        } else if (rc == QC_EUNREACH) {
            snprintf(p->why, sizeof p->why, "no route to %s", cfg->ip);
            ck_fill(&p->ck, CK_TCP_UNREACHABLE, NULL);
        } else if (rc == QC_ESOCK) {
            snprintf(p->why, sizeof p->why, "cannot open a socket to %s: %s", cfg->ip, strerror(errno));
            ck_fill(&p->ck, CK_LOCAL, NULL);
        } else {
            snprintf(p->why, sizeof p->why, "cannot open a socket to %s (%d)", cfg->ip, rc);
            ck_fill(&p->ck, CK_LOCAL, NULL);
        }
        if (p->ready) return 0;
        if (!p->why[0]) {
            snprintf(p->why, sizeof p->why, "%s answered but was not ready within %d s", cfg->ip,
                     timeout_s > 0 ? timeout_s : 8);
            ck_fill(&p->ck, CK_QUIC, NULL);
        }
        hy2c_close(p->c);
        hy2c_free(p->c);
        p->c = NULL;
        if (i + 1 >= (unsigned)count || now_ns() >= end) {
            snprintf(why, why_n, "%s", p->why);
            ck_set(p->ck.code, p->ck.arg);
            return rc ? rc : HY2_RUN_TIMEOUT;
        }
    }
}

static int probe(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *handshake_ms, int *ttfb_ms,
                 const struct probe_target *tg, size_t tg_n) {
    if (handshake_ms) *handshake_ms = -1;
    if (ttfb_ms) *ttfb_ms = -1;
    uint64_t t0 = now_ns(), end = t0 + (uint64_t)(timeout_s > 0 ? timeout_s : 8) * 1000000000u;
    struct hy2_nodecfg cfg;
    struct pr p;
    int rc = up(n, timeout_s, end, &p, &cfg, why, why_n);
    if (rc) return rc;
    if (handshake_ms) *handshake_ms = ms_of(p.t_ready - t0);
    size_t which;
    uint64_t now = now_ns(), mid = tg[0].url && end > now ? now + (end - now) / 2 : end;
    rc = targets(&p, tg, tg_n, mid, why, why_n, ttfb_ms, &which);
    if (tg[0].url && rc != HY2_RUN_CLOSED) {
        struct hfb f = { &p, end, ttfb_ms };
        rc = probe_fallback(rc, 1, why, why_n, hy2_builtin, &f);
    }
    hy2c_close(p.c);
    hy2c_free(p.c);
    return rc;
}

int hy2_probe_timed(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *handshake_ms, int *ttfb_ms) {
    size_t count;
    const struct probe_target *tg = probe_v4_targets(&count);
    return probe(n, timeout_s, why, why_n, handshake_ms, ttfb_ms, tg, count);
}

int hy2_probe6(const struct vless_node *n, int timeout_s, char *why, size_t why_n) {
    return probe(n, timeout_s, why, why_n, NULL, NULL, PROBE6_TARGETS, sizeof PROBE6_TARGETS / sizeof PROBE6_TARGETS[0]);
}

struct hsvc {
    struct pr p;
    struct hy2_nodecfg cfg;
    struct probe_target tg;
    char host[256];
    uint64_t end;
    uint8_t buf[65536];
};

static int open_step(void *u) {
    struct pr *p = u;
    int rc = hy2c_tcp_open(p->c, p->tg->host, p->tg->port, &p->sid);
    if (rc == QC_EAGAIN) return p->closed ? 2 : 0;
    if (rc) return 2;
    p->open = 1;
    return 1;
}

static int rx_step(void *u) {
    struct pr *p = u;
    return p->buf_n > p->buf_off || p->ended || p->refused || p->closed || p->over;
}

static int tx_step(void *u) {
    struct pr *p = u;
    return hy2c_tcp_room(p->c, p->sid) > 0 || p->ended || p->refused || p->closed;
}

static long hsvc_rd(void *u, unsigned char *b, size_t cap) {
    struct hsvc *h = u;
    struct pr *p = &h->p;
    if (!rx_step(p)) {
        if (now_ns() >= h->end) return -2;
        hy2_run(p->c, h->end, rx_step, p, NULL);
    }
    if (p->buf_off < p->buf_n) {
        size_t k = p->buf_n - p->buf_off < cap ? p->buf_n - p->buf_off : cap;
        memcpy(b, p->buf + p->buf_off, k);
        p->buf_off += k;
        if (p->buf_off == p->buf_n) p->buf_off = p->buf_n = 0;
        hy2c_tcp_consumed(p->c, p->sid, k);
        return (long)k;
    }
    if (p->over || p->refused || p->closed) return -1;
    if (p->ended) return 0;
    return -2;
}

static long hsvc_wr(void *u, const unsigned char *b, size_t n) {
    struct hsvc *h = u;
    struct pr *p = &h->p;
    for (;;) {
        if (p->closed || p->refused || p->ended) return -1;
        if (now_ns() >= h->end) return -2;
        ssize_t w = hy2c_tcp_send(p->c, p->sid, b, n);
        if (w > 0) {
            hy2c_flush(p->c);
            return (long)w;
        }
        if (w < 0 && w != QC_EAGAIN) return -1;
        if (hy2_run(p->c, h->end, tx_step, p, NULL) == HY2_RUN_TIMEOUT) return -2;
    }
}

static void hsvc_close(void *u) {
    struct hsvc *h = u;
    if (h->p.open && !h->p.ended && !h->p.closed) hy2c_tcp_close(h->p.c, h->p.sid);
    hy2c_close(h->p.c);
    hy2c_free(h->p.c);
    free(h);
}

static int hsvc_failed(void *u) { return ((struct hsvc *)u)->p.closed; }

int hy2_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                 char *why, size_t why_n) {
    struct hsvc *h = calloc(1, sizeof *h);
    if (!h) {
        snprintf(why, why_n, "out of memory");
        return -1;
    }
    struct ck keep;
    ck_get(&keep);
    h->end = now_ns() + (uint64_t)(timeout_s > 0 ? timeout_s : 8) * 1000000000u;
    int rc = up(n, timeout_s, h->end, &h->p, &h->cfg, why, why_n);
    ck_set(keep.code, keep.arg);
    if (rc) {
        free(h);
        return -1;
    }
    struct pr *p = &h->p;
    snprintf(h->host, sizeof h->host, "%s", host);
    h->tg.host = h->host;
    h->tg.port = port;
    p->tg = &h->tg;
    p->buf = h->buf;
    p->buf_cap = sizeof h->buf;
    int r = open_step(p);
    if (r == 0) r = hy2_run(p->c, h->end, open_step, p, NULL);
    if (r != 1) {
        snprintf(why, why_n, "%s", p->closed ? p->why : "the node opened no stream");
        hy2c_close(p->c);
        hy2c_free(p->c);
        free(h);
        return -1;
    }
    out->io = (struct tls13_io){ .rd = hsvc_rd, .wr = hsvc_wr, .u = h };
    out->close = hsvc_close;
    out->node_failed = hsvc_failed;
    out->u = h;
    return 0;
}
