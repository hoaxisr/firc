/* Connection to a VLESS node and the check that the node accepted us.
 *
 * Reality has no negative answer. A server that does not recognise the client does not refuse:
 * it proxies the connection to the real site it hides behind. The handshake can complete, the
 * keys agree, TLS comes up, and it is still that site, not the tunnel.
 *
 * Only the first byte of the VLESS response tells them apart: the server answers with version 0,
 * the real site with anything else (HTTP, HTML, a redirect). So vless_probe() below is the only
 * honest check of a node; the node choice at startup and the pool's health check use it.
 *
 * Connection setup (TCP to every address, security, transports) lives in proto/transport. This
 * file holds what knows VLESS: the node as transport parameters and the probe with a VLESS request.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <strings.h>
#include <arpa/inet.h>
#include <errno.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "vless.h"
#include "vless_proto.h"
#include "vision.h"
#include "client.h"
#include "svcurl.h"
#include "svcget.h"
#include "sublink.h"
#include "reality.h"
#include "fmlink.h"
#include "xconn.h"

int vless_connect(const struct vless_node *node, struct transport *conn, int timeout_s) {
    struct tr_node tn, td;
    sl_tr_nodes(node, &tn, &td);
    return transport_open(conn, &tn, timeout_s);
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* The node check: the only way to learn whether Reality accepted us.
 *
 * Ask the server to connect to a known live address and look at the first byte of the answer.
 * Version 0 is a VLESS response: the server is ours. Anything else means we were not accepted
 * and talk to the real site; that connection works and a page loads, so without this check the
 * node would look healthy. The answer also measures latency over the path real traffic takes.
 *
 * The target is the check URL when one is set (--check-url), else two fixed addresses. The next
 * target (the fixed ones after the URL, the second after the first) is tried only when the target
 * may be to blame: the server connection came up but no data or a wrong answer came back. A
 * handshake failure or a Reality rejection belongs to the node, and retrying it would double the
 * probe time of every dead node. */
const struct probe_target PROBE_TARGETS[2] = {
    { { 1, 1, 1, 1 }, 4, "1.1.1.1", 80, "/", 0, 0 },
    { { 8, 8, 8, 8 }, 4, "8.8.8.8", 80, "/", 0, 0 },
};
const struct probe_target PROBE6_TARGETS[2] = {
    { { 0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 }, 16, "[2606:4700:4700::1111]", 80, "/", 0, 0 },
    { { 0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88 }, 16, "[2001:4860:4860::8888]", 80, "/", 0, 0 },
};

static char g_url[PROBE_URL_MAX + 1];
static char g_url_host[PROBE_URL_MAX + 1];
static char g_url_path[PROBE_URL_MAX + 2];
static struct probe_target g_url_t;
static int g_url_on;
static _Thread_local int g_fell;
static pthread_mutex_t g_warn_mu = PTHREAD_MUTEX_INITIALIZER;
static char (*g_warned)[128];
static size_t g_warned_n, g_warned_cap;

static void set_tr(int rc, const struct vless_node *node) {
    struct ck k;
    transport_ck(rc, node, &k);
    ck_set(k.code, k.arg);
}

static int refuse(char *why, size_t why_n, const char *what) {
    if (why_n) snprintf(why, why_n, "%s", what);
    return -1;
}

int probe_url_set(const char *url, char *why, size_t why_n) {
    struct probe_target t;
    if (probe_url_parse(url, &t, g_url_host, g_url_path, why, why_n)) return -1;
    t.host = g_url_host;
    t.path = g_url_path;
    g_url_t = t;
    snprintf(g_url, sizeof g_url, "%s", url);
    g_url_on = 1;
    return 0;
}

void probe_url_reset(void) {
    g_url_on = 0;
    g_url[0] = 0;
    pthread_mutex_lock(&g_warn_mu);
    g_warned_n = 0;
    pthread_mutex_unlock(&g_warn_mu);
}

const char *probe_url(void) { return g_url_on ? g_url : NULL; }

const struct probe_target *probe_v4_targets(size_t *n) {
    if (g_url_on) {
        *n = 1;
        return &g_url_t;
    }
    *n = sizeof PROBE_TARGETS / sizeof PROBE_TARGETS[0];
    return PROBE_TARGETS;
}

size_t probe_request(const struct probe_target *t, const char *fp, uint8_t *out, size_t cap) {
    if (t->tls) {
        struct reality_cfg cfg = { .sni = t->ip_len ? "" : t->host, .fp = fp, .plain = 1 };
        struct reality_state st;
        size_t n = 0;
        int rc = reality_build_hello(&cfg, &st, out, cap, &n);
        memset(&st, 0, sizeof st);
        return rc ? 0 : n;
    }
    char port[8] = "";
    if (t->port != 80) snprintf(port, sizeof port, ":%u", (unsigned)t->port);
    char tmp[PROBE_REQ_CAP];
    int n = snprintf(tmp, sizeof tmp, "GET %s HTTP/1.1\r\nHost: %s%s\r\nConnection: close\r\n\r\n",
                     t->path ? t->path : "/", t->host, port);
    if (n <= 0 || (size_t)n >= sizeof tmp || (size_t)n > cap) return 0;
    memcpy(out, tmp, (size_t)n);
    return (size_t)n;
}

size_t probe_verdict_min(const struct probe_target *t) {
    if (!t->url) return 1;
    return t->tls ? 2 : 13;
}

int probe_verdict(const struct probe_target *t, const uint8_t *b, size_t n, char *why, size_t why_n) {
    if (!t->url) {
        if (n) return 0;
        ck_set(CK_TARGET_NO_DATA, NULL);
        return refuse(why, why_n, "the target sent no data");
    }
    if (t->tls) {
        if (n >= 2 && b[0] == 0x16 && b[1] == 0x03) return 0;
        ck_set(CK_CHECK_URL_NO_TLS, NULL);
        if (why_n) snprintf(why, why_n, "%s did not answer TLS", t->host);
        return -1;
    }
    if (n < 13 || (memcmp(b, "HTTP/1.0 ", 9) && memcmp(b, "HTTP/1.1 ", 9)) ||
        b[9] < '0' || b[9] > '9' || b[10] < '0' || b[10] > '9' || b[11] < '0' || b[11] > '9' ||
        (b[12] != ' ' && b[12] != '\r')) {
        ck_set(CK_CHECK_URL_NOT_HTTP, NULL);
        return refuse(why, why_n, "not an HTTP answer");
    }
    if (!memcmp(b + 9, "204", 3)) return 0;
    char st[4] = { (char)b[9], (char)b[10], (char)b[11], 0 };
    ck_set(CK_CHECK_URL, st);
    if (why_n) snprintf(why, why_n, "the check URL answered %s, not 204", st);
    return -1;
}

static int probe_once(const struct vless_node *node, int64_t until, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms,
                      const struct probe_target *tg, int need_data, int *connected);

static int64_t probe_until(int timeout_s) {
    return now_ms() + (int64_t)(timeout_s > 0 ? timeout_s : 8) * 1000;
}

int vless_probe(const struct vless_node *node, int timeout_s, char *why, size_t why_n) {
    return vless_probe_timed(node, timeout_s, why, why_n, NULL, NULL);
}

static int probe_targets(const struct vless_node *node, int64_t until, char *why, size_t why_n,
                         int *handshake_ms, int *ttfb_ms, const struct probe_target *tg, size_t tg_n,
                         int need_data, size_t *which, int *connected) {
    int rc = TR_EIO;
    *connected = 0;
    for (size_t i = 0; i < tg_n; i++) {
        int64_t now = now_ms(), end = until > now ? now + (until - now) / (int64_t)(tg_n - i) : now;
        rc = probe_once(node, end, why, why_n, handshake_ms, ttfb_ms, &tg[i], need_data, connected);
        *which = i;
        if (rc == 0) return 0;
        if (!*connected || rc == VLESS_CONN_EREJECTED || rc == VLESS_CONN_EBADUUID)
            return rc;
    }
    return rc;
}

int probe_fallback(int rc, int ours, char *why, size_t why_n,
                   int (*builtin)(void *u, char *why, size_t why_n, size_t *which), void *u) {
    g_fell = 0;
    if (!rc || !ours || !probe_url()) return rc;
    char first[160], second[160];
    snprintf(first, sizeof first, "%s", why);
    struct ck fk;
    ck_get(&fk);
    size_t which = 0;
    if (builtin(u, second, sizeof second, &which) == 0) {
        snprintf(why, why_n, "%s failed (%s), %s answered", probe_url(), first, PROBE_TARGETS[which].host);
        g_fell = 1;
        return 0;
    }
    snprintf(why, why_n, "%s (built-in targets: %s)", first, second);
    ck_set(fk.code, fk.arg);
    return rc;
}

int probe_warn_due(const char *node, int fell_back) {
    pthread_mutex_lock(&g_warn_mu);
    size_t i = 0;
    while (i < g_warned_n && strcmp(g_warned[i], node)) i++;
    int due = 0;
    if (!fell_back && i < g_warned_n) {
        memmove(g_warned[i], g_warned[g_warned_n - 1], sizeof g_warned[0]);
        g_warned_n--;
    } else if (fell_back && i == g_warned_n) {
        due = 1;
        if (g_warned_n == g_warned_cap) {
            size_t cap = g_warned_cap ? g_warned_cap * 2 : 16;
            char (*w)[128] = realloc(g_warned, cap * sizeof *w);
            if (w) {
                g_warned = w;
                g_warned_cap = cap;
            }
        }
        if (g_warned_n < g_warned_cap) snprintf(g_warned[g_warned_n++], sizeof g_warned[0], "%s", node);
    }
    pthread_mutex_unlock(&g_warn_mu);
    return due;
}

int probe_fell_back(void) { return g_fell; }

void probe_fell_back_clear(void) { g_fell = 0; }

struct vfb { const struct vless_node *node; int64_t until; int *hs, *ttfb; };

static int vless_builtin(void *u, char *why, size_t why_n, size_t *which) {
    struct vfb *f = u;
    int connected;
    return probe_targets(f->node, f->until, why, why_n, f->hs, f->ttfb, PROBE_TARGETS,
                         sizeof(PROBE_TARGETS) / sizeof(PROBE_TARGETS[0]), 0, which, &connected);
}

int vless_probe_timed(const struct vless_node *node, int timeout_s, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms) {
    size_t n, which;
    int connected;
    g_fell = 0;
    const struct probe_target *tg = probe_v4_targets(&n);
    int64_t until = probe_until(timeout_s), now = now_ms();
    int rc = probe_targets(node, tg[0].url ? now + (until - now) / 2 : until, why, why_n, handshake_ms, ttfb_ms,
                           tg, n, tg[0].url, &which, &connected);
    if (!tg[0].url) return rc;
    struct vfb f = { node, until, handshake_ms, ttfb_ms };
    int ours = connected && rc != VLESS_CONN_EREJECTED && rc != VLESS_CONN_EBADUUID;
    return probe_fallback(rc, ours, why, why_n, vless_builtin, &f);
}

int vless_probe6(const struct vless_node *node, int timeout_s, char *why, size_t why_n) {
    size_t which;
    int connected;
    return probe_targets(node, probe_until(timeout_s), why, why_n, NULL, NULL, PROBE6_TARGETS,
                         sizeof(PROBE6_TARGETS) / sizeof(PROBE6_TARGETS[0]), 1, &which, &connected);
}

static int probe_take(struct vision *v, const unsigned char *b, size_t n, unsigned char *body, size_t cap,
               size_t *body_n) {
    while (n) {
        if (!v) {
            size_t k = n < cap - *body_n ? n : cap - *body_n;
            memcpy(body + *body_n, b, k);
            *body_n += k;
            return 0;
        }
        size_t used = 0, pl_n = 0;
        const unsigned char *pl = NULL;
        if (vision_unwrap(v, b, n, &used, &pl, &pl_n) != 0) return -1;
        if (!used && !pl_n) return 0;
        size_t k = pl_n < cap - *body_n ? pl_n : cap - *body_n;
        if (k) memcpy(body + *body_n, pl, k);
        *body_n += k;
        b += used;
        n -= used;
    }
    return 0;
}

static int probe_once(const struct vless_node *node, int64_t until, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms,
                      const struct probe_target *tg, int need_data, int *connected) {
    if (handshake_ms) *handshake_ms = -1;
    if (ttfb_ms) *ttfb_ms = -1;
    *connected = 0;

    struct transport c;
    int64_t t0 = now_ms();
    int64_t left_ms = until > t0 ? until - t0 : 0;
    int rc = vless_connect(node, &c, left_ms > 1000 ? (int)((left_ms + 999) / 1000) : 1);
    if (rc) {
        snprintf(why, why_n, "%s", vless_strerror(rc));
        set_tr(rc, node);
        return rc;
    }
    if (handshake_ms) *handshake_ms = (int)(now_ms() - t0);
    *connected = 1;

    unsigned char uuid[16];
    if (vless_uuid_parse(node->uuid, uuid) != 0) {
        transport_close(&c);
        snprintf(why, why_n, "bad UUID");
        ck_set(CK_BAD_LINK, "uuid");
        return VLESS_CONN_EBADUUID;
    }

    unsigned char req[512 + PROBE_REQ_CAP];
    size_t req_n = tg->ip_len
                       ? vless_build_request(uuid, VLESS_CMD_TCP, NULL, tg->ip, (int)tg->ip_len, tg->port,
                                             node->flow, req, 512)
                       : vless_build_request(uuid, VLESS_CMD_TCP, tg->host, NULL, 0, tg->port, node->flow, req,
                                             512);
    if (!req_n) { transport_close(&c); snprintf(why, why_n, "cannot build the request header"); ck_set(CK_LOCAL, NULL); return TR_EIO; }

    /* A minimal HTTP request goes with the header: the server does not answer until it has
     * data to forward, and without it the probe would wait for the timeout. */
    size_t http_used = probe_request(tg, node->fp, req + req_n, sizeof(req) - req_n);
    if (!http_used) { transport_close(&c); snprintf(why, why_n, "the check request does not fit"); ck_set(CK_LOCAL, NULL); return TR_EIO; }
    req_n += http_used;

    /* With Vision the VLESS header goes raw, immediately followed by the first Vision frame
     * with the data; the header is not inside the frame. In Xray's XtlsPadding the wrapping
     * applies to data buffers, and "we do a long padding to hide vless header" means the next
     * frame's padding hides the header by sharing its TLS record. With the header inside the
     * frame the server matches the frame's UUID, then reads the VLESS version and the start of
     * the header's UUID as the command and lengths, and closes the connection, which looks
     * like a key rejection. */
    if (node->flow[0]) {
        struct vision vis;
        vision_init(&vis, uuid);
        unsigned char framed[8192];
        size_t header_n = req_n - http_used;
        size_t fn = 0;
        if (vision_wrap(&vis, req + header_n, req_n - header_n, 0, framed, sizeof(framed), &fn)) { transport_close(&c); snprintf(why, why_n, "cannot build the Vision frame"); ck_set(CK_LOCAL, NULL); return TR_EIO; }
        /* One write: the header and the frame must leave together, or their split across
         * records becomes a recognisable feature itself. */
        unsigned char together[8704];
        if (header_n + fn > sizeof(together)) { transport_close(&c); snprintf(why, why_n, "request too large"); ck_set(CK_LOCAL, NULL); return TR_EIO; }
        memcpy(together, req, header_n);
        memcpy(together + header_n, framed, fn);
        rc = transport_write(&c, together, header_n + fn);
    } else {
        rc = transport_write(&c, req, req_n);
    }
    if (rc) {
        transport_close(&c);
        snprintf(why, why_n, "request not sent: %s", vless_strerror(rc));
        set_tr(rc, node);
        return rc;
    }
    int64_t t_sent = now_ms();

    /* Sized by the transport's minimum: over HTTP/2 one read returns up to a whole TLS record,
     * and a smaller buffer would fail on a legal frame. */
    unsigned char buf[VLESS_MIN_RECV_CAP];
    unsigned char head[2 + 255];
    unsigned char body[16];
    size_t head_n = 0, total = 0, skip = 0, body_n = 0;
    size_t need = need_data ? probe_verdict_min(tg) : 0;
    int pr = VLESS_EAGAIN, vbad = 0;
    struct vision vrx;
    if (node->flow[0]) vision_init(&vrx, uuid);
    /* Wait for data by the clock, not by a number of attempts. A read of zero bytes means
     * "nothing yet": an HTTP/2 control frame (SETTINGS, WINDOW_UPDATE) or a record not fully
     * arrived. Reads are non-blocking (the tunnel runs one loop for all connections), so a
     * fixed number of attempts passes in microseconds, before the answer can arrive, and fails
     * a working node. Wait on the socket, not in a busy loop. */
    int64_t rx_deadline = until;
    for (;;) {
        size_t got = 0;
        int64_t left = rx_deadline - now_ms();
        if (left < 1) left = 1;
        struct timeval rtv = { .tv_sec = (time_t)(left / 1000), .tv_usec = (suseconds_t)(left % 1000) * 1000 };
        setsockopt(transport_fd(&c), SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof rtv);
        rc = transport_read(&c, buf, sizeof(buf), &got);
        if (rc) break;
        if (got) {
            /* Timed before parsing: parsing waits for nothing, and counting it would measure
             * our own work. */
            if (!total && ttfb_ms) *ttfb_ms = (int)(now_ms() - t_sent);
            size_t before = total;
            total += got;
            size_t take = got < sizeof(head) - head_n ? got : sizeof(head) - head_n;
            memcpy(head + head_n, buf, take);
            head_n += take;
            if (pr == VLESS_EAGAIN) pr = vless_parse_response(head, head_n, &skip);
            if (pr == 0 && total > skip) {
                size_t from = skip > before ? skip - before : 0;
                vbad = probe_take(node->flow[0] ? &vrx : NULL, buf + from, got - from, body, sizeof body, &body_n);
            }
            if (pr == VLESS_EPROTO || vbad || (pr == 0 && body_n >= need)) break;
            continue;
        }
        if (now_ms() >= rx_deadline) break;
        struct pollfd pw = { .fd = transport_fd(&c), .events = POLLIN, .revents = 0 };
        poll(&pw, 1, 200);
    }
    transport_close(&c);

    if (pr == VLESS_EPROTO) {
        /* The silent Reality rejection. Say it plainly: otherwise it looks like a working
         * node, since TLS is up and an answer came, only from the cover site. */
        snprintf(why, why_n,
                 "server did not accept the key — the cover site answers, not the tunnel "
                 "(check pbk, sid and sni)");
        ck_set(!strcmp(node->security, "reality") ? CK_DECOY : CK_OTHER, NULL);
        return VLESS_CONN_EREJECTED;
    }
    if (pr == 0 && vbad) {
        snprintf(why, why_n, "an invalid Vision frame after the VLESS response");
        ck_set(CK_OTHER, NULL);
        return TR_EIO;
    }
    if (pr == 0 && need_data && !body_n) {
        snprintf(why, why_n, "the target sent no data after the VLESS response");
        ck_set(CK_TARGET_NO_DATA, NULL);
        return TR_EIO;
    }
    if (pr == 0 && need_data && probe_verdict(tg, body, body_n, why, why_n)) return TR_EIO;
    if (pr == 0) {
        snprintf(why, why_n, "ok, VLESS response (%zu bytes)", total);
        return 0;
    }
    if (rc) {
        snprintf(why, why_n, "no response: %s", vless_strerror(rc));
        set_tr(rc, node);
        return rc;
    }
    ck_set(CK_VLESS_NO_DATA, NULL);
    if (!total) { snprintf(why, why_n, "server sent no data"); return TR_EIO; }
    snprintf(why, why_n, "response too short (%zu bytes)", total);
    return TR_EIO;
}

const char *vless_strerror(int rc) {
    switch (rc) {
        case VLESS_CONN_EBADUUID: return "bad UUID";
        case VLESS_CONN_EREJECTED: return "server did not accept the key";
        default: return transport_strerror(rc);
    }
}

#define VSVC_PEND_INIT (VLESS_MIN_RECV_CAP + 512u)
#define VSVC_PEND_MAX  (4u * 1024u * 1024u)
#define VSVC_GRPC_MAX  (H2_MIN_READ_CAP + 7u)
#define VSVC_UP_WRITE  8192u

struct vsvc {
    struct transport c;
    struct vision vis;
    int64_t until;
    svc_stop_fn stop;
    void *stop_u;
    int vision, is_reality, sent, est, rejected;
    int rx_eof, rx_err, snd_tmo_s;
    unsigned char uuid[16];
    unsigned char head[2 + 255];
    size_t head_n, off, n, pend_cap;
    unsigned char *pend;
    char host[256];
    uint16_t port;
    const char *flow;
    unsigned char out[512 + 2 * VISION_BUF + 2 * TLS13_MAX_REC];
    unsigned char rx[VLESS_MIN_RECV_CAP];
};

static int vsvc_pend_push(struct vsvc *s, const unsigned char *b, size_t n) {
    if (!n) return 0;
    if (n > VSVC_PEND_MAX) return -1;
    if (s->off == s->n) s->off = s->n = 0;
    if (s->off > 0 && (s->n > VSVC_PEND_MAX - n || s->n + n > s->pend_cap)) {
        memmove(s->pend, s->pend + s->off, s->n - s->off);
        s->n -= s->off;
        s->off = 0;
    }
    if (s->n > VSVC_PEND_MAX - n) return -1;
    size_t need = s->n + n;
    if (need > s->pend_cap) {
        size_t cap = s->pend_cap ? s->pend_cap : VSVC_PEND_INIT;
        while (cap < need) {
            if (cap >= VSVC_PEND_MAX) {
                cap = VSVC_PEND_MAX;
                break;
            }
            cap = cap > VSVC_PEND_MAX / 2 ? VSVC_PEND_MAX : cap * 2;
        }
        unsigned char *p = realloc(s->pend, cap);
        if (!p) return -1;
        s->pend = p;
        s->pend_cap = cap;
    }
    memcpy(s->pend + s->n, b, n);
    s->n += n;
    return 0;
}

static int vsvc_take(struct vsvc *s, const unsigned char *b, size_t n) {
    if (!s->vision) return vsvc_pend_push(s, b, n);
    while (n) {
        size_t used = 0, pl_n = 0;
        const unsigned char *pl = NULL;
        if (vision_unwrap(&s->vis, b, n, &used, &pl, &pl_n) != 0) return -1;
        if (!used && !pl_n) break;
        if (pl_n) {
            if (vision_filtering(&s->vis) && !s->vis.recv_direct) vision_filter(&s->vis, pl, pl_n);
            if (vsvc_pend_push(s, pl, pl_n)) return -1;
        }
        b += used;
        n -= used;
    }
    if (s->vis.recv_direct && !transport_rx_direct(&s->c) && !s->c.enc) transport_direct(&s->c);
    return 0;
}

static int vsvc_feed(struct vsvc *s, const unsigned char *b, size_t n) {
    if (s->est) return vsvc_take(s, b, n);
    size_t take = n < sizeof s->head - s->head_n ? n : sizeof s->head - s->head_n;
    memcpy(s->head + s->head_n, b, take);
    s->head_n += take;
    size_t skip = 0;
    int pr = vless_parse_response(s->head, s->head_n, &skip);
    if (pr == VLESS_EAGAIN) return 0;
    if (pr != 0) {
        s->rejected = 1;
        ck_set(s->is_reality ? CK_DECOY : CK_OTHER, NULL);
        return -1;
    }
    s->est = 1;
    if (vsvc_take(s, s->head + skip, s->head_n - skip)) return -1;
    return take < n ? vsvc_take(s, b + take, n - take) : 0;
}

static int vsvc_stopped(const struct vsvc *s) {
    return s->stop && s->stop(s->stop_u);
}

static int vsvc_clean_eof(const struct vsvc *s, int rc) {
    if (s->c.fr == &tr_grpc) return rc == H2_ERESET && s->c.h2.done && !s->c.h2.why[0];
    if (s->c.fr == &tr_xhttp) {
        const struct xs *xs = s->c.xh.mode == XH_STREAM_ONE ? &s->c.xh.f.one : &s->c.xh.f.down;
        return rc == H2_ERESET && !xs_failed(xs);
    }
    return rc == TR_ECLOSED;
}

static void vsvc_set_rcvtimeo(int fd, int64_t ms) {
    if (fd < 0) return;
    if (ms < 1) ms = 1;
    if (ms > 200) ms = 200;
    struct timeval tv = { .tv_sec = (time_t)(ms / 1000), .tv_usec = (suseconds_t)(ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

static int vsvc_xconn_wait(struct xconn *xc, int64_t left) {
    if (!xc || xc->state != XC_LIVE || xc->link.fd < 0) return -1;
    if ((!xc->link.plain && tls13_has_record(&xc->link.tls)) || fm_pending(xc->link.tls.fm)) {
        if (xconn_io(xc, EPOLLIN, (uint64_t)now_ms())) return -1;
        return 0;
    }
    short ev = POLLIN | (xconn_wants_out(xc) ? POLLOUT : 0);
    struct pollfd p = { .fd = xc->link.fd, .events = ev, .revents = 0 };
    int wait_ms = left < 200 ? (int)(left > 0 ? left : 1) : 200;
    int pr = poll(&p, 1, wait_ms);
    if (pr < 0) return errno == EINTR ? 0 : -1;
    if (pr == 0) return 0;
    uint32_t xev = 0;
    if (p.revents & POLLIN) xev |= EPOLLIN;
    if (p.revents & POLLOUT) xev |= EPOLLOUT;
    if (p.revents & POLLERR) xev |= EPOLLERR;
    if (p.revents & POLLHUP) xev |= EPOLLHUP;
    return xconn_io(xc, xev, (uint64_t)now_ms()) ? -1 : 0;
}

static long vsvc_rd(void *u, unsigned char *b, size_t cap) {
    struct vsvc *s = u;
    if (vsvc_stopped(s)) return SVC_ECANCEL;
    while (s->off == s->n) {
        if (s->rx_err) return -1;
        if (s->rx_eof) return 0;
        s->off = s->n = 0;
        if (vsvc_stopped(s)) return SVC_ECANCEL;
        int64_t left = s->until - now_ms();
        if (left <= 0) return SVC_ETIMEOUT;
        if (s->c.fr != &tr_xhttp) {
            int fd = transport_fd(&s->c);
            if (!transport_has_data(&s->c)) {
                struct pollfd pw = { .fd = fd, .events = POLLIN, .revents = 0 };
                int pr = poll(&pw, 1, left < 200 ? (int)left : 200);
                if (pr < 0 && errno != EINTR) return -1;
                if (pr <= 0) continue;
            }
            vsvc_set_rcvtimeo(fd, s->until - now_ms());
        }
        size_t got = 0;
        errno = 0;
        int rc = transport_read(&s->c, s->rx, sizeof s->rx, &got);
        int err = errno;
        if (got && vsvc_feed(s, s->rx, got)) {
            s->rx_err = TR_EIO;
            return -1;
        }
        if (rc) {
            if (rc == TR_EIO && s->c.fr != &tr_xhttp &&
                (s->c.link.plain || s->c.link.rx_direct) &&
                (err == EAGAIN || err == EWOULDBLOCK) && !vsvc_stopped(s) && now_ms() < s->until)
                continue;
            if (vsvc_clean_eof(s, rc)) {
                s->rx_eof = 1;
                if (s->off < s->n) break;
                return 0;
            }
            s->rx_err = rc;
            if (vsvc_stopped(s)) return SVC_ECANCEL;
            return now_ms() >= s->until ? SVC_ETIMEOUT : -1;
        }
        if (got) continue;
        if (vsvc_stopped(s)) return SVC_ECANCEL;
        left = s->until - now_ms();
        if (left <= 0) return SVC_ETIMEOUT;
        if (s->c.fr == &tr_xhttp) {
            struct xconn *rd = s->c.xh.mode != XH_STREAM_ONE && s->c.xh.priv[1] ? s->c.xh.priv[1] : s->c.xh.priv[0];
            if (vsvc_xconn_wait(rd, left)) {
                if (transport_has_data(&s->c)) continue;
                return -1;
            }
        } else if (!transport_has_data(&s->c)) {
            struct pollfd pw = { .fd = transport_fd(&s->c), .events = POLLIN, .revents = 0 };
            poll(&pw, 1, left < 200 ? (int)left : 200);
        }
    }
    size_t k = s->n - s->off < cap ? s->n - s->off : cap;
    memcpy(b, s->pend + s->off, k);
    s->off += k;
    return (long)k;
}

static long vsvc_wr(void *u, const unsigned char *b, size_t n) {
    struct vsvc *s = u;
    if (vsvc_stopped(s)) return SVC_ECANCEL;
    if (s->rx_err || s->rx_eof) return -1;
    if (now_ms() >= s->until) return SVC_ETIMEOUT;
    if (!n) return 0;
    size_t len = 0;
    if (!s->sent) {
        unsigned char ip[16];
        int ip_len = inet_pton(AF_INET, s->host, ip) == 1 ? 4
                   : inet_pton(AF_INET6, s->host, ip) == 1 ? 16 : 0;
        len = ip_len ? vless_build_request(s->uuid, VLESS_CMD_TCP, NULL, ip, ip_len, s->port, s->flow, s->out, 512)
                     : vless_build_request(s->uuid, VLESS_CMD_TCP, s->host, NULL, 0, s->port, s->flow, s->out, 512);
        if (!len) return -1;
    }
    int is_grpc = s->c.fr == &tr_grpc;
    int is_xhttp = s->c.fr == &tr_xhttp;
    size_t chunk = n < TLS13_MAX_REC + 5 ? n : TLS13_MAX_REC + 5;
    if (is_grpc) {
        size_t max_in = s->vision ? VSVC_UP_WRITE : (VSVC_GRPC_MAX > len ? VSVC_GRPC_MAX - len : 0);
        if (!max_in) return -1;
        if (chunk > max_in) chunk = max_in;
    }
    for (;;) {
        if (vsvc_stopped(s)) return SVC_ECANCEL;
        if (s->rx_err || s->rx_eof) return -1;
        int64_t left = s->until - now_ms();
        if (left <= 0) return SVC_ETIMEOUT;
        long room = -1;
        if (!s->vision) {
            room = transport_room(&s->c);
            if (room > 0) {
                long avail = room - (long)len;
                if (avail > 0 && chunk > (size_t)avail) chunk = (size_t)avail;
            }
        }
        if (is_xhttp) {
            s->c.xh.stop = s->stop;
            s->c.xh.stop_u = s->stop_u;
            s->c.xh.until_ms = (uint64_t)s->until;
            s->c.xh.wait_ms = left < 60000 ? (int)left : 60000;
        } else {
            int rem_s = left > 1000 ? (int)((left + 999) / 1000) : 1;
            if (!s->snd_tmo_s || rem_s < s->snd_tmo_s) {
                struct timeval stv = { .tv_sec = rem_s, .tv_usec = 0 };
                setsockopt(transport_fd(&s->c), SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof stv);
                s->snd_tmo_s = rem_s;
            }
        }
        struct vision saved = s->vis;
        size_t fn = 0;
        size_t wrap_cap = sizeof s->out - len;
        if (is_grpc && VSVC_GRPC_MAX - len < wrap_cap) wrap_cap = VSVC_GRPC_MAX - len;
        int wr = VISION_PLAIN;
        if (s->vision && (s->vis.is_padding || vision_filtering(&s->vis)))
            wr = vision_wrap(&s->vis, b, chunk, transport_can_tx_direct(&s->c), s->out + len, wrap_cap, &fn);
        if (wr == VISION_EFIT) return -1;
        if (wr == VISION_PLAIN) {
            if (chunk > wrap_cap) return -1;
            memcpy(s->out + len, b, chunk);
            fn = chunk;
        }
        int rc = transport_write(&s->c, s->out, len + fn);
        if (rc == 0) {
            if (s->vis.tx_switch) {
                transport_tx_direct(&s->c);
                s->vis.tx_switch = 0;
            }
            s->sent = 1;
            return (long)chunk;
        }
        if (rc != H2_EWINDOW) {
            if (vsvc_stopped(s)) return SVC_ECANCEL;
            return now_ms() >= s->until ? SVC_ETIMEOUT : -1;
        }
        s->vis = saved;
        if (is_xhttp) {
            struct xconn *xc = s->c.xh.priv[0];
            if (!xc || xc->state != XC_LIVE || xc->link.fd < 0) return -1;
            if (s->c.xh.mode == XH_PACKET_UP && !xhttp_packet_wait_needed(&s->c) &&
                !s->vision && room > (long)len && chunk > 1) {
                chunk /= 2;
                continue;
            }
            if (vsvc_xconn_wait(xc, left)) return -1;
            continue;
        }
        if (is_grpc) {
            int fd = transport_fd(&s->c);
            if (!transport_has_data(&s->c)) {
                struct pollfd pw = { .fd = fd, .events = POLLIN, .revents = 0 };
                int pr = poll(&pw, 1, left < 200 ? (int)left : 200);
                if (pr < 0 && errno != EINTR) return -1;
                if (pr <= 0) continue;
            }
            vsvc_set_rcvtimeo(fd, s->until - now_ms());
            size_t got = 0;
            errno = 0;
            int rrc = transport_read(&s->c, s->rx, sizeof s->rx, &got);
            int err = errno;
            if (got && vsvc_feed(s, s->rx, got)) {
                s->rx_err = TR_EIO;
                return -1;
            }
            if (rrc) {
                if (rrc == TR_EIO && (s->c.link.plain || s->c.link.rx_direct) &&
                    (err == EAGAIN || err == EWOULDBLOCK) && !vsvc_stopped(s) && now_ms() < s->until)
                    continue;
                if (vsvc_clean_eof(s, rrc)) {
                    s->rx_eof = 1;
                    return -1;
                }
                s->rx_err = rrc;
                if (vsvc_stopped(s)) return SVC_ECANCEL;
                if (now_ms() >= s->until) return SVC_ETIMEOUT;
                return -1;
            }
            continue;
        }
        return -1;
    }
}

static void vsvc_close(void *u) {
    struct vsvc *s = u;
    transport_close(&s->c);
    free(s->pend);
    free(s);
}

static int vsvc_failed(void *u) { return ((struct vsvc *)u)->rejected; }

int vless_svc_open_ex(const struct vless_node *n, const char *host, uint16_t port, uint64_t dl_ms,
                      svc_stop_fn stop, void *stop_u, int *hs_ms, struct svc_stream *out, char *why, size_t why_n) {
    if (hs_ms) *hs_ms = -1;
    if (why_n) why[0] = 0;
    if (stop && stop(stop_u)) {
        snprintf(why, why_n, "canceled");
        return SVC_ECANCEL;
    }
    int64_t t0 = now_ms();
    int64_t left_ms = (int64_t)dl_ms - t0;
    if (left_ms <= 0) {
        snprintf(why, why_n, "no answer in time");
        ck_set(CK_TCP_TIMEOUT, NULL);
        return SVC_ETIMEOUT;
    }
    struct vsvc *s = calloc(1, sizeof *s);
    if (!s) {
        snprintf(why, why_n, "out of memory");
        ck_set(CK_LOCAL, NULL);
        return -1;
    }
    if (vless_uuid_parse(n->uuid, s->uuid) != 0) {
        free(s);
        snprintf(why, why_n, "bad UUID");
        ck_set(CK_BAD_LINK, "uuid");
        return -1;
    }
    s->until = (int64_t)dl_ms;
    s->stop = stop;
    s->stop_u = stop_u;
    int tmo_s = left_ms > 1000 ? (int)((left_ms + 999) / 1000) : 1;
    int rc = vless_connect(n, &s->c, tmo_s);
    if (rc) {
        snprintf(why, why_n, "%s", vless_strerror(rc));
        set_tr(rc, n);
        free(s);
        return -1;
    }
    if (hs_ms) {
        int dt = (int)(now_ms() - t0);
        *hs_ms = dt > 0 ? dt : 1;
    }
    snprintf(s->host, sizeof s->host, "%s", host);
    s->port = port;
    s->flow = n->flow;
    s->vision = n->flow[0] != 0;
    s->is_reality = !strcmp(n->security, "reality");
    if (s->vision) vision_init(&s->vis, s->uuid);
    out->io = (struct tls13_io){ .rd = vsvc_rd, .wr = vsvc_wr, .u = s };
    out->close = vsvc_close;
    out->node_failed = vsvc_failed;
    out->u = s;
    out->stop = stop;
    out->stop_u = stop_u;
    return 0;
}

int vless_svc_open(const struct vless_node *n, const char *host, uint16_t port, int timeout_s, struct svc_stream *out,
                   char *why, size_t why_n) {
    struct ck keep;
    ck_get(&keep);
    uint64_t dl_ms = (uint64_t)probe_until(timeout_s);
    int rc = vless_svc_open_ex(n, host, port, dl_ms, NULL, NULL, NULL, out, why, why_n);
    ck_set(keep.code, keep.arg);
    return rc ? -1 : 0;
}
