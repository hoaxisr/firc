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
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/epoll.h>
#include <time.h>
#include <strings.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "vless.h"
#include "vless_proto.h"
#include "vision.h"
#include "client.h"
#include "sublink.h"
#include "reality.h"
#include "xconn.h"
#include "fmlink.h"
#include "pstream.h"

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

static int host_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
           c == '_';
}

int probe_url_set(const char *url, char *why, size_t why_n) {
    if (!url) return refuse(why, why_n, "no check URL");
    size_t len = strlen(url);
    if (len > PROBE_URL_MAX) return refuse(why, why_n, "the check URL is longer than 256 characters");
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)url[i] <= 0x20 || (unsigned char)url[i] >= 0x7f)
            return refuse(why, why_n, "the check URL has a space or a non-ASCII character");
    int tls;
    size_t at;
    if (!strncasecmp(url, "http://", 7)) { tls = 0; at = 7; }
    else if (!strncasecmp(url, "https://", 8)) { tls = 1; at = 8; }
    else return refuse(why, why_n, "the check URL is not http:// or https://");
    size_t auth = strcspn(url + at, "/?#");
    size_t hl = strcspn(url + at, ":/?#");
    if (!hl) return refuse(why, why_n, "the check URL has no host");
    for (size_t i = 0; i < hl; i++)
        if (!host_char((unsigned char)url[at + i])) return refuse(why, why_n, "the check URL host is not a name");
    unsigned long port = tls ? 443 : 80;
    if (hl < auth) {
        size_t pl = auth - hl - 1;
        if (!pl || pl > 5) return refuse(why, why_n, "the check URL port is not 1..65535");
        port = 0;
        for (size_t i = 0; i < pl; i++) {
            char c = url[at + hl + 1 + i];
            if (c < '0' || c > '9') return refuse(why, why_n, "the check URL port is not 1..65535");
            port = port * 10 + (unsigned long)(c - '0');
        }
        if (!port || port > 65535) return refuse(why, why_n, "the check URL port is not 1..65535");
    }
    const char *rest = url + at + auth;
    size_t rl = strcspn(rest, "#");
    memcpy(g_url, url, len + 1);
    memcpy(g_url_host, url + at, hl);
    g_url_host[hl] = 0;
    size_t pp = 0;
    if (rl == 0 || rest[0] != '/') g_url_path[pp++] = '/';
    memcpy(g_url_path + pp, rest, rl);
    g_url_path[pp + rl] = 0;
    memset(&g_url_t, 0, sizeof g_url_t);
    if (inet_pton(AF_INET, g_url_host, g_url_t.ip) == 1) g_url_t.ip_len = 4;
    g_url_t.host = g_url_host;
    g_url_t.port = (uint16_t)port;
    g_url_t.path = g_url_path;
    g_url_t.tls = tls;
    g_url_t.url = 1;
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

struct vless_ps {
    struct pstream base;
    struct transport t;
    struct vision vis;
    unsigned char uuid[16];
    char host[256];
    char flow[32];
    uint16_t port;
    uint8_t header_sent, established, has_flow, is_reality, eof;
    unsigned char head[2 + 255];
    size_t head_n;
    unsigned char rx[VLESS_MIN_RECV_CAP + VISION_BUF];
    size_t rx_off, rx_n;
    unsigned char tmp[VLESS_MIN_RECV_CAP];
    unsigned char out[8192 + 512 + 2048];
};

static int vless_ps_is_eof(const struct vless_ps *ps, int rc) {
    if (!ps->established) return 0;
    /* TLS13_ENOTIFY aliases TR_ECLOSED; raw TLS13_ECLOSED is unexpected truncation. */
    if (rc == TR_ECLOSED) return 1;
    if (rc == H2_ERESET && ps->t.fr == &tr_grpc && ps->t.h2.done && !ps->t.h2.why[0]) return 1;
    if (rc == H2_ERESET && ps->t.fr == &tr_xhttp) {
        const struct xs *rd = ps->t.xh.mode == XH_STREAM_ONE ? &ps->t.xh.f.one : &ps->t.xh.f.down;
        if (!xs_failed(rd)) return 1;
    }
    return 0;
}

static void vless_ps_ck(const struct vless_ps *ps, int rc) {
    if (rc >= 0 || rc == PSTREAM_ETIMEOUT || rc == PSTREAM_ECANCEL || rc == VLESS_CONN_EREJECTED)
        return;
    struct ck cur;
    ck_get(&cur);
    if (cur.code != CK_OTHER) return;
    if (!ps->established && (rc == TR_ECLOSED || rc == TLS13_ECLOSED))
        ck_set(CK_VLESS_NO_DATA, NULL);
    else
        set_tr(rc, NULL);
}

static int vless_ps_push(struct vless_ps *ps, const unsigned char *d, size_t n) {
    if (!n) return 0;
    if (ps->rx_off && ps->rx_n + n > sizeof(ps->rx)) {
        memmove(ps->rx, ps->rx + ps->rx_off, ps->rx_n - ps->rx_off);
        ps->rx_n -= ps->rx_off;
        ps->rx_off = 0;
    }
    if (ps->rx_n + n > sizeof(ps->rx)) return TR_EIO;
    memcpy(ps->rx + ps->rx_n, d, n);
    ps->rx_n += n;
    return 0;
}

static int vless_ps_deliver(struct vless_ps *ps, const unsigned char *cur, size_t left) {
    if (!ps->established) {
        size_t take = left < sizeof(ps->head) - ps->head_n ? left : sizeof(ps->head) - ps->head_n;
        size_t before = ps->head_n;
        memcpy(ps->head + ps->head_n, cur, take);
        ps->head_n += take;
        size_t skip = 0;
        int pr = vless_parse_response(ps->head, ps->head_n, &skip);
        if (pr == VLESS_EPROTO) {
            ck_set(ps->is_reality ? CK_DECOY : CK_OTHER, NULL);
            return VLESS_CONN_EREJECTED;
        }
        if (pr == VLESS_EAGAIN) return 0;
        if (pr != 0) return TR_EIO;
        ps->established = 1;
        size_t consumed = skip > before ? skip - before : 0;
        cur += consumed;
        left -= consumed;
    }
    if (ps->has_flow && left) {
        if (ps->rx_off) {
            memmove(ps->rx, ps->rx + ps->rx_off, ps->rx_n - ps->rx_off);
            ps->rx_n -= ps->rx_off;
            ps->rx_off = 0;
        }
        size_t start = ps->rx_n;
        while (left) {
            size_t used = 0, pl_n = 0;
            const unsigned char *pl = NULL;
            int ur = vision_unwrap(&ps->vis, cur, left, &used, &pl, &pl_n);
            if (ur == VISION_EPROTO) return TR_EIO;
            if (ur != 0 || (!used && !pl_n)) break;
            cur += used;
            left -= used;
            if (!pl_n) continue;
            if (vless_ps_push(ps, pl, pl_n)) return TR_EIO;
        }
        if (vision_filtering(&ps->vis) && !ps->vis.recv_direct && ps->rx_n > start) {
            size_t off = start;
            while (off < ps->rx_n && vision_filtering(&ps->vis) && !ps->vis.recv_direct) {
                size_t step = ps->rx_n - off;
                if (step > VISION_BUF) step = VISION_BUF;
                vision_filter(&ps->vis, ps->rx + off, step);
                off += step;
            }
        }
        if (ps->vis.recv_direct && !transport_rx_direct(&ps->t) && !ps->t.enc)
            transport_direct(&ps->t);
        return 0;
    }
    return vless_ps_push(ps, cur, left);
}

static int vless_ps_pump(struct vless_ps *ps) {
    const unsigned char *data = NULL;
    size_t got = 0;
    int rc = transport_read_zc(&ps->t, ps->tmp, sizeof(ps->tmp), &data, &got);
    if (rc) {
        if (vless_ps_is_eof(ps, rc)) { ps->eof = 1; return 0; }
        vless_ps_ck(ps, rc);
        return rc;
    }
    if (got) {
        rc = vless_ps_deliver(ps, data, got);
        if (rc) vless_ps_ck(ps, rc);
        return rc;
    }
    return 0;
}

static int vless_ps_wait_fd(int fd, short ev, short *rev, uint64_t dl_ms,
                            pstream_stop_fn stop, void *ud) {
    if (rev) *rev = 0;
    if (fd < 0) return TR_ECLOSED;
    for (;;) {
        if (stop && stop(ud)) return PSTREAM_ECANCEL;
        uint64_t now = tr_mono_ms();
        if (now >= dl_ms) return PSTREAM_ETIMEOUT;
        uint64_t rem = dl_ms - now;
        int tmo = rem > 200 ? 200 : (int)rem;
        struct pollfd pw = { .fd = fd, .events = ev, .revents = 0 };
        int pr = poll(&pw, 1, tmo);
        if (pr > 0) {
            if (rev) *rev = pw.revents;
            return 0;
        }
        if (pr < 0 && errno != EINTR) return TR_EIO;
    }
}

static int vless_ps_write(struct pstream *s, const unsigned char *buf, size_t n, uint64_t dl_ms,
                          pstream_stop_fn stop, void *ud) {
    struct vless_ps *ps = (struct vless_ps *)s;
    while (n > 0) {
        if (stop && stop(ud)) return PSTREAM_ECANCEL;
        if (tr_mono_ms() >= dl_ms) return PSTREAM_ETIMEOUT;
        size_t chunk = n > 8192 ? 8192 : n;
        size_t hlen = 0;
        if (!ps->header_sent) {
            unsigned char ip[16];
            int ip_len = 0;
            if (inet_pton(AF_INET, ps->host, ip) == 1) ip_len = 4;
            else if (inet_pton(AF_INET6, ps->host, ip) == 1) ip_len = 16;
            hlen = vless_build_request(ps->uuid, VLESS_CMD_TCP,
                                       ip_len ? NULL : ps->host, ip_len ? ip : NULL, ip_len,
                                       ps->port, ps->has_flow ? ps->flow : NULL,
                                       ps->out, sizeof(ps->out));
            if (!hlen) return TR_EIO;
        }
        if (!ps->has_flow) {
            long room = transport_room(&ps->t);
            if (room > (long)hlen && (size_t)(room - (long)hlen) < chunk)
                chunk = (size_t)(room - (long)hlen);
        }
        struct vision vis_before = ps->vis;
        const unsigned char *body = buf;
        size_t send_n = chunk;
        int wr = VISION_PLAIN;
        size_t fn = 0;
        if (ps->has_flow && (ps->vis.is_padding || vision_filtering(&ps->vis)))
            wr = vision_wrap(&ps->vis, buf, chunk, transport_can_tx_direct(&ps->t),
                             ps->out + hlen, sizeof(ps->out) - hlen, &fn);
        if (wr == VISION_EFIT) return TR_EIO;
        if (!wr) {
            body = ps->out;
            send_n = hlen + fn;
        } else if (hlen) {
            if (hlen + chunk > sizeof(ps->out)) return TR_EIO;
            memcpy(ps->out + hlen, buf, chunk);
            body = ps->out;
            send_n = hlen + chunk;
        }
        int rc = transport_write(&ps->t, body, send_n);
        if (rc == H2_EWINDOW) {
            ps->vis = vis_before;
            if (ps->t.fr == &tr_xhttp && ps->t.xh.priv[0]) {
                struct xconn *xc = ps->t.xh.priv[0];
                if (xc->state != XC_LIVE) {
                    int xrc = xc->rc ? xc->rc : H2_ERESET;
                    vless_ps_ck(ps, xrc);
                    return xrc;
                }
                int has_buf = (!xc->link.plain && tls13_has_record(&xc->link.tls)) ||
                              fm_pending(xc->link.tls.fm);
                uint32_t xev = EPOLLIN | (xconn_wants_out(xc) ? EPOLLOUT : 0);
                if (!has_buf) {
                    short ev = (short)(POLLIN | (xconn_wants_out(xc) ? POLLOUT : 0));
                    short rev = 0;
                    int wrc = vless_ps_wait_fd(xc->link.fd, ev, &rev, dl_ms, stop, ud);
                    if (wrc) { vless_ps_ck(ps, wrc); return wrc; }
                    xev = ((rev & (POLLIN | POLLHUP | POLLERR)) ? EPOLLIN : 0) |
                          ((rev & POLLOUT) ? EPOLLOUT : 0);
                }
                if (xev && xconn_io(xc, xev, tr_mono_ms()) < 0) {
                    int xrc = xc->rc ? xc->rc : TR_EIO;
                    vless_ps_ck(ps, xrc);
                    return xrc;
                }
            } else {
                if (!transport_has_data(&ps->t)) {
                    int wrc = vless_ps_wait_fd(transport_fd(&ps->t), POLLIN, NULL, dl_ms, stop, ud);
                    if (wrc) { vless_ps_ck(ps, wrc); return wrc; }
                }
                int wrc = vless_ps_pump(ps);
                if (wrc) return wrc;
                if (ps->eof) { vless_ps_ck(ps, H2_ERESET); return H2_ERESET; }
            }
            continue;
        }
        if (rc) { vless_ps_ck(ps, rc); return rc; }
        if (ps->vis.tx_switch) {
            transport_tx_direct(&ps->t);
            ps->vis.tx_switch = 0;
        }
        ps->header_sent = 1;
        buf += chunk;
        n -= chunk;
    }
    return 0;
}

static int vless_ps_read(struct pstream *s, unsigned char *buf, size_t cap, size_t *got,
                         uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    struct vless_ps *ps = (struct vless_ps *)s;
    *got = 0;
    while (ps->rx_off == ps->rx_n) {
        if (ps->eof) return 0;
        if (stop && stop(ud)) return PSTREAM_ECANCEL;
        if (tr_mono_ms() >= dl_ms) return PSTREAM_ETIMEOUT;
        if (!transport_has_data(&ps->t)) {
            int wrc = vless_ps_wait_fd(transport_fd(&ps->t), POLLIN, NULL, dl_ms, stop, ud);
            if (wrc) { vless_ps_ck(ps, wrc); return wrc; }
        }
        int rc = vless_ps_pump(ps);
        if (rc) return rc;
    }
    size_t avail = ps->rx_n - ps->rx_off;
    size_t take = avail < cap ? avail : cap;
    memcpy(buf, ps->rx + ps->rx_off, take);
    ps->rx_off += take;
    if (ps->rx_off == ps->rx_n) ps->rx_off = ps->rx_n = 0;
    *got = take;
    return 0;
}

static void vless_ps_close(struct pstream *s) {
    struct vless_ps *ps = (struct vless_ps *)s;
    transport_close(&ps->t);
    free(ps);
}

static const struct pstream_ops g_vless_ps_ops = {
    .write = vless_ps_write,
    .read = vless_ps_read,
    .close = vless_ps_close,
};

int vless_pstream_open(const struct vless_node *node, const char *host, uint16_t port,
                       uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                       struct pstream **out, int *handshake_ms, char *why, size_t why_n) {
    *out = NULL;
    if (handshake_ms) *handshake_ms = -1;
    if (stop && stop(ud)) { snprintf(why, why_n, "canceled"); return PSTREAM_ECANCEL; }
    uint64_t t0 = tr_mono_ms();
    if (t0 >= dl_ms) { snprintf(why, why_n, "timeout"); return PSTREAM_ETIMEOUT; }

    struct vless_ps *ps = calloc(1, sizeof(*ps));
    if (!ps) {
        snprintf(why, why_n, "out of memory");
        ck_set(CK_LOCAL, NULL);
        return TR_EIO;
    }
    if (vless_uuid_parse(node->uuid, ps->uuid) != 0) {
        free(ps);
        snprintf(why, why_n, "bad UUID");
        ck_set(CK_BAD_LINK, "uuid");
        return VLESS_CONN_EBADUUID;
    }
    ps->base.ops = &g_vless_ps_ops;
    snprintf(ps->host, sizeof(ps->host), "%s", host);
    ps->port = port;
    ps->is_reality = !strcmp(node->security, "reality");
    if (node->flow[0]) {
        ps->has_flow = 1;
        snprintf(ps->flow, sizeof(ps->flow), "%s", node->flow);
        vision_init(&ps->vis, ps->uuid);
    }

    uint64_t rem_s = (dl_ms - t0 + 999) / 1000;
    int timeout_s = rem_s > 600 ? 600 : (rem_s < 1 ? 1 : (int)rem_s);
    int rc = vless_connect(node, &ps->t, timeout_s);
    if (rc) {
        snprintf(why, why_n, "connect: %s", vless_strerror(rc));
        set_tr(rc, node);
        free(ps);
        return rc;
    }
    if (handshake_ms) *handshake_ms = (int)(tr_mono_ms() - t0);
    *out = &ps->base;
    return 0;
}
