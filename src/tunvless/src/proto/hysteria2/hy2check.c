#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hy2check.h"
#include "hy2node.h"
#include "hy2run.h"
#include "client.h"
#include "pstream.h"

struct pr {
    struct hy2c *c;
    const struct probe_target *tg;
    const char *fp;
    int ready, closed, open, ended, refused, got;
    uint8_t rx[16];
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

static void hy2_closed_ck(struct hy2c *c, struct ck *ck) {
    if (hy2c_fail_ck(c, ck)) return;
    int t = hy2c_tls_code(c);
    if (t) {
        ck_fill(ck, (enum ck_code)t, NULL);
    } else if (hy2c_by_peer(c)) {
        char a[64];
        hy2c_peer_reason(c, a, sizeof a);
        ck_fill(ck, CK_QUIC_CLOSED, a);
    } else {
        ck_fill(ck, CK_QUIC, NULL);
    }
}

static void closed_ck(struct pr *p) { hy2_closed_ck(p->c, &p->ck); }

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

static int probe(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *handshake_ms, int *ttfb_ms,
                 const struct probe_target *tg, size_t tg_n) {
    if (handshake_ms) *handshake_ms = -1;
    if (ttfb_ms) *ttfb_ms = -1;
    uint64_t t0 = now_ns(), end = t0 + (uint64_t)(timeout_s > 0 ? timeout_s : 8) * 1000000000u;
    struct hy2_nodecfg cfg;
    for (unsigned i = 0;; i++) {
        int count = hy2_nodecfg(n, i, &cfg);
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
        cfg.c.qc.keepalive_ms = 0;
        cfg.c.qc.hop_mode = 0;
        struct pr p;
        memset(&p, 0, sizeof p);
        p.fp = n->fp;
        uint64_t hear = now_ns() + (uint64_t)HY2_ANSWER_MS * 1000000u;
        int rc = hy2c_open(&cfg.c, &g_ops, &p, &p.c);
        if (rc == 0) {
            rc = hy2_run(p.c, hear < end ? hear : end, ready_step, &p, NULL);
            int silent = rc == HY2_RUN_TIMEOUT && !heard(p.c);
            if (silent && n->ports[0])
                snprintf(p.why, sizeof p.why, "no answer from %s on port %u", cfg.ip, (unsigned)cfg.c.qc.port);
            else if (silent) snprintf(p.why, sizeof p.why, "no answer from %s", cfg.ip);
            else if (rc == HY2_RUN_TIMEOUT) rc = hy2_run(p.c, end, ready_step, &p, NULL);
            if (silent) ck_fill_int(&p.ck, CK_HY2_NO_ANSWER, cfg.c.qc.port);
            else if (p.closed) closed_ck(&p);
            if (rc == QC_ESOCK) {
                snprintf(p.why, sizeof p.why, "cannot watch the socket to %s", cfg.ip);
                ck_fill(&p.ck, CK_LOCAL, NULL);
            }
        } else {
            snprintf(p.why, sizeof p.why, "cannot open a socket to %s (%d)", cfg.ip, rc);
            ck_fill(&p.ck, CK_LOCAL, NULL);
        }
        if (p.ready) {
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
        if (!p.why[0]) {
            snprintf(p.why, sizeof p.why, "%s answered but was not ready within %d s", cfg.ip,
                     timeout_s > 0 ? timeout_s : 8);
            ck_fill(&p.ck, CK_QUIC, NULL);
        }
        hy2c_close(p.c);
        hy2c_free(p.c);
        if (i + 1 >= (unsigned)count || now_ns() >= end) {
            snprintf(why, why_n, "%s", p.why);
            ck_set(p.ck.code, p.ck.arg);
            return rc ? rc : HY2_RUN_TIMEOUT;
        }
    }
}

int hy2_probe_timed(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *handshake_ms, int *ttfb_ms) {
    size_t count;
    const struct probe_target *tg = probe_v4_targets(&count);
    return probe(n, timeout_s, why, why_n, handshake_ms, ttfb_ms, tg, count);
}

int hy2_probe6(const struct vless_node *n, int timeout_s, char *why, size_t why_n) {
    return probe(n, timeout_s, why, why_n, NULL, NULL, PROBE6_TARGETS, sizeof PROBE6_TARGETS / sizeof PROBE6_TARGETS[0]);
}

struct hy2_ps_blk {
    struct hy2_ps_blk *next;
    size_t off, n;
    unsigned char d[];
};

struct hy2_ps {
    struct pstream base;
    struct hy2c *c;
    int64_t sid;
    struct hy2_ps_blk *qh, *qt;
    int ready, open, fin, ended_clean, refused, closed, oom, err;
    char why[160], msg[128];
    struct ck ck;
};

static uint64_t hy2_now_ms(void) { return now_ns() / 1000000u; }

static void hy2_ps_set_ck(struct hy2_ps *p, int rc) {
    if (rc >= 0 || rc == PSTREAM_ETIMEOUT || rc == PSTREAM_ECANCEL) return;
    struct ck cur;
    ck_get(&cur);
    if (cur.code != CK_OTHER) return;
    if (p->refused) {
        ck_set(CK_TARGET_UNREACHABLE, p->msg);
    } else if (p->closed && p->c) {
        struct ck k;
        hy2_closed_ck(p->c, &k);
        ck_set(k.code, k.arg);
    } else if (p->oom) {
        ck_set(CK_LOCAL, NULL);
    } else {
        ck_set(CK_QUIC, NULL);
    }
}

static void hp_ready(void *u, uint64_t rx, int udp) {
    (void)rx; (void)udp;
    ((struct hy2_ps *)u)->ready = 1;
}

static void hp_data(void *u, int64_t sid, const uint8_t *d, size_t n, int fin) {
    struct hy2_ps *p = u;
    if (!p->open || sid != p->sid) return;
    if (n) {
        struct hy2_ps_blk *b = malloc(sizeof(*b) + n);
        if (!b) { p->oom = 1; p->err = HY2_RUN_CLOSED; return; }
        b->next = NULL;
        b->off = 0;
        b->n = n;
        memcpy(b->d, d, n);
        if (p->qt) p->qt->next = b;
        else p->qh = b;
        p->qt = b;
    }
    if (fin) p->fin = 1;
}

static void hp_sid(void *u, int64_t sid) { (void)u; (void)sid; }
static void hp_none(void *u) { (void)u; }

static void hp_refused(void *u, int64_t sid, const char *msg) {
    struct hy2_ps *p = u;
    if (!p->open || sid != p->sid) return;
    p->refused = 1;
    p->err = HY2_RUN_CLOSED;
    snprintf(p->msg, sizeof p->msg, "%s", msg ? msg : "");
    snprintf(p->why, sizeof p->why, "%s", msg && msg[0] ? msg : "stream refused");
}

static void hp_sclose(void *u, int64_t sid, int how) {
    struct hy2_ps *p = u;
    if (!p->open || sid != p->sid) return;
    if (how == HY2C_END_CLEAN) p->ended_clean = 1;
    else p->err = HY2_RUN_CLOSED;
}

static void hp_udp(void *u, uint32_t s, const char *a, size_t an, const uint8_t *d, size_t n) {
    (void)u; (void)s; (void)a; (void)an; (void)d; (void)n;
}

static void hp_closed(void *u, int reason, const char *why) {
    struct hy2_ps *p = u;
    (void)reason;
    p->closed = 1;
    p->err = HY2_RUN_CLOSED;
    snprintf(p->why, sizeof p->why, "%s", why && why[0] ? why : "the connection closed");
}

static const struct hy2c_ops g_hp_ops = {
    .on_ready = hp_ready,
    .on_stream_data = hp_data,
    .on_stream_writable = hp_sid,
    .on_streams_open = hp_none,
    .on_stream_refused = hp_refused,
    .on_stream_close = hp_sclose,
    .on_udp = hp_udp,
    .on_closed = hp_closed,
};

static int hy2_ps_pump(struct hy2_ps *p, uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    if (stop && stop(ud)) return PSTREAM_ECANCEL;
    hy2c_flush(p->c);
    if (p->err) return p->err;
    uint64_t now = hy2_now_ms();
    if (now >= dl_ms) return PSTREAM_ETIMEOUT;
    uint64_t rem = dl_ms - now;
    int left = rem > 600000 ? 600000 : (int)rem;
    int qt = hy2c_timeout_ms(p->c);
    int tmo = left;
    if (qt >= 0 && qt < tmo) tmo = qt;
    if (stop && tmo > 200) tmo = 200;
    int fd = hy2c_fd(p->c);
    if (fd < 0 || hy2c_closed(p->c)) return p->err ? p->err : HY2_RUN_CLOSED;
    struct pollfd pf = { .fd = fd, .events = POLLIN };
    int pr = poll(&pf, 1, tmo);
    if (pr > 0 && (pf.revents & (POLLIN | POLLERR | POLLHUP)))
        hy2c_on_readable(p->c);
    if (hy2c_deadline_ns(p->c) <= now_ns()) hy2c_on_timer(p->c);
    hy2c_flush(p->c);
    if (stop && stop(ud)) return PSTREAM_ECANCEL;
    return p->err ? p->err : (hy2_now_ms() >= dl_ms ? PSTREAM_ETIMEOUT : 0);
}

static int hy2_ps_write(struct pstream *s, const unsigned char *buf, size_t n, uint64_t dl_ms,
                        pstream_stop_fn stop, void *ud) {
    struct hy2_ps *p = (struct hy2_ps *)s;
    while (n > 0) {
        if (p->err) { hy2_ps_set_ck(p, p->err); return p->err; }
        if (stop && stop(ud)) return PSTREAM_ECANCEL;
        if (hy2_now_ms() >= dl_ms) return PSTREAM_ETIMEOUT;
        ssize_t w = hy2c_tcp_send(p->c, p->sid, buf, n);
        if (w > 0) {
            buf += (size_t)w;
            n -= (size_t)w;
            hy2c_flush(p->c);
            continue;
        }
        if (w == QC_EAGAIN || w == 0) {
            int rc = hy2_ps_pump(p, dl_ms, stop, ud);
            if (rc) { hy2_ps_set_ck(p, rc); return rc; }
            continue;
        }
        hy2_ps_set_ck(p, (int)w);
        return (int)w;
    }
    return 0;
}

static int hy2_ps_read(struct pstream *s, unsigned char *buf, size_t cap, size_t *got, uint64_t dl_ms,
                       pstream_stop_fn stop, void *ud) {
    struct hy2_ps *p = (struct hy2_ps *)s;
    *got = 0;
    while (!p->qh) {
        if (p->oom) { hy2_ps_set_ck(p, HY2_RUN_CLOSED); return HY2_RUN_CLOSED; }
        if (p->fin || p->ended_clean) return 0;
        if (p->err) { hy2_ps_set_ck(p, p->err); return p->err; }
        int rc = hy2_ps_pump(p, dl_ms, stop, ud);
        if (p->oom) { hy2_ps_set_ck(p, HY2_RUN_CLOSED); return HY2_RUN_CLOSED; }
        if (p->qh) break;
        if (p->fin || p->ended_clean) return 0;
        if (rc) { hy2_ps_set_ck(p, rc); return rc; }
    }
    size_t taken = 0;
    while (p->qh && taken < cap) {
        struct hy2_ps_blk *b = p->qh;
        size_t avail = b->n - b->off;
        size_t step = avail < cap - taken ? avail : cap - taken;
        memcpy(buf + taken, b->d + b->off, step);
        b->off += step;
        taken += step;
        if (b->off == b->n) {
            p->qh = b->next;
            if (!p->qh) p->qt = NULL;
            free(b);
        }
    }
    if (taken && p->c) {
        /* Replenish QUIC stream/connection credit so >2 MiB downloads do not stall. */
        if (!p->ended_clean && !p->err) hy2c_tcp_consumed(p->c, p->sid, taken);
        else if (p->ended_clean) hy2c_conn_consumed(p->c, taken);
        hy2c_flush(p->c);
    }
    *got = taken;
    return 0;
}

static void hy2_ps_close(struct pstream *s) {
    struct hy2_ps *p = (struct hy2_ps *)s;
    if (p->c) {
        if (p->open && !p->ended_clean && !p->err) hy2c_tcp_close(p->c, p->sid);
        hy2c_close(p->c);
        hy2c_free(p->c);
    }
    while (p->qh) {
        struct hy2_ps_blk *b = p->qh;
        p->qh = b->next;
        free(b);
    }
    free(p);
}

static const struct pstream_ops g_hy2_ps_ops = {
    .write = hy2_ps_write,
    .read = hy2_ps_read,
    .close = hy2_ps_close,
};

int hy2_pstream_open(const struct vless_node *n, const char *host, uint16_t port,
                     uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                     struct pstream **out, int *handshake_ms, char *why, size_t why_n) {
    *out = NULL;
    if (handshake_ms) *handshake_ms = -1;
    uint64_t t0 = hy2_now_ms();
    if (t0 >= dl_ms) { snprintf(why, why_n, "timeout"); return PSTREAM_ETIMEOUT; }

    struct hy2_nodecfg cfg;
    for (unsigned i = 0;; i++) {
        if (stop && stop(ud)) { snprintf(why, why_n, "canceled"); return PSTREAM_ECANCEL; }
        int count = hy2_nodecfg(n, i, &cfg);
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
        cfg.c.qc.keepalive_ms = 0;
        cfg.c.qc.hop_mode = 0;
        struct hy2_ps *p = calloc(1, sizeof(*p));
        if (!p) {
            snprintf(why, why_n, "out of memory");
            ck_set(CK_LOCAL, NULL);
            return HY2_RUN_CLOSED;
        }
        p->base.ops = &g_hy2_ps_ops;
        int rc = hy2c_open(&cfg.c, &g_hp_ops, p, &p->c);
        if (rc == 0) {
            uint64_t hear = hy2_now_ms() + HY2_ANSWER_MS;
            if (hear > dl_ms) hear = dl_ms;
            while (!p->ready && !p->err) {
                rc = hy2_ps_pump(p, hear, stop, ud);
                if (rc) break;
            }
            int silent = !p->ready && !p->err && rc == PSTREAM_ETIMEOUT && !heard(p->c);
            if (silent && n->ports[0])
                snprintf(p->why, sizeof p->why, "no answer from %s on port %u", cfg.ip, (unsigned)cfg.c.qc.port);
            else if (silent)
                snprintf(p->why, sizeof p->why, "no answer from %s", cfg.ip);
            else if (!p->ready && !p->err && rc == PSTREAM_ETIMEOUT && heard(p->c) && hy2_now_ms() < dl_ms) {
                rc = 0;
                while (!p->ready && !p->err) {
                    rc = hy2_ps_pump(p, dl_ms, stop, ud);
                    if (rc) break;
                }
            }
            if (silent) ck_fill_int(&p->ck, CK_HY2_NO_ANSWER, cfg.c.qc.port);
            else if (p->closed) hy2_closed_ck(p->c, &p->ck);
            else if (!p->ready && rc != PSTREAM_ECANCEL) ck_fill(&p->ck, CK_QUIC, NULL);
            if (!p->ready && !p->why[0]) {
                if (rc == PSTREAM_ECANCEL) snprintf(p->why, sizeof p->why, "canceled");
                else if (rc == PSTREAM_ETIMEOUT) snprintf(p->why, sizeof p->why, "timeout");
                else snprintf(p->why, sizeof p->why, "no answer from %s", cfg.ip);
            }
        } else {
            snprintf(p->why, sizeof p->why, "cannot open a socket to %s (%d)", cfg.ip, rc);
            ck_fill(&p->ck, CK_LOCAL, NULL);
        }
        if (p->ready) {
            if (handshake_ms) *handshake_ms = (int)(hy2_now_ms() - t0);
            while (!p->open && !p->err) {
                int orc = hy2c_tcp_open(p->c, host, port, &p->sid);
                if (orc == 0) { p->open = 1; break; }
                if (orc != QC_EAGAIN) { p->err = orc; break; }
                orc = hy2_ps_pump(p, dl_ms, stop, ud);
                if (orc) { p->err = orc; break; }
            }
            if (p->open && !p->err) {
                hy2c_flush(p->c);
                *out = &p->base;
                return 0;
            }
            rc = p->err ? p->err : HY2_RUN_CLOSED;
            snprintf(why, why_n, "%s",
                     p->why[0] ? p->why
                     : rc == PSTREAM_ECANCEL ? "canceled"
                     : rc == PSTREAM_ETIMEOUT ? "timeout"
                     : "cannot open stream");
            hy2_ps_set_ck(p, rc);
            hy2_ps_close(&p->base);
            return rc;
        }
        char saved_why[sizeof p->why];
        struct ck saved_ck = p->ck;
        snprintf(saved_why, sizeof saved_why, "%s", p->why);
        hy2_ps_close(&p->base);
        if (rc == PSTREAM_ECANCEL || i + 1 >= (unsigned)count || hy2_now_ms() >= dl_ms) {
            snprintf(why, why_n, "%s", saved_why);
            if (rc != PSTREAM_ECANCEL && saved_ck.code != CK_OTHER)
                ck_set(saved_ck.code, saved_ck.arg);
            return rc ? rc : PSTREAM_ETIMEOUT;
        }
    }
}
