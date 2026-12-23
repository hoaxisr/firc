#include "dsyflow.h"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dsyframe.h"
#include "dsyhello.h"
#include "dsyplan.h"
#include "../lib/osrand.h"

#ifndef TCP_REPAIR
#define TCP_REPAIR 19
#endif
#ifndef TCP_REPAIR_QUEUE
#define TCP_REPAIR_QUEUE 20
#endif
#ifndef TCP_QUEUE_SEQ
#define TCP_QUEUE_SEQ 21
#endif
#ifndef TCP_TIMESTAMP
#define TCP_TIMESTAMP 24
#endif
#ifndef TCP_REPAIR_WINDOW
#define TCP_REPAIR_WINDOW 29
#endif
#ifndef TCP_RECV_QUEUE
#define TCP_RECV_QUEUE 1
#endif
#ifndef TCP_SEND_QUEUE
#define TCP_SEND_QUEUE 2
#endif
#ifndef TCP_REPAIR_ON
#define TCP_REPAIR_ON 1
#endif
#ifndef TCP_REPAIR_OFF
#define TCP_REPAIR_OFF 0
#endif
#ifndef TCP_REPAIR_OFF_NO_WP
#define TCP_REPAIR_OFF_NO_WP (-1)
#endif
#ifndef TCPI_OPT_TIMESTAMPS
#define TCPI_OPT_TIMESTAMPS 1
#endif

#define NO_WINDOW UINT32_MAX

static int set_int(int fd, int opt, int v) {
    return setsockopt(fd, IPPROTO_TCP, opt, &v, sizeof v);
}

int dsy_repair_off(int fd) {
    if (set_int(fd, TCP_REPAIR, TCP_REPAIR_OFF_NO_WP) == 0) return 0;
    int ttl = 0, hop = 1;
    socklen_t l = sizeof ttl;
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &l) < 0 || setsockopt(fd, IPPROTO_IP, IP_TTL, &hop, sizeof hop) < 0) return -1;
    int rc = set_int(fd, TCP_REPAIR, TCP_REPAIR_OFF);
    if (setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) < 0) return -1;
    return rc;
}

static int snapshot(int fd, uint32_t *snd, uint32_t *rcv, uint32_t *open) {
    if (set_int(fd, TCP_REPAIR, TCP_REPAIR_ON) < 0) return -1;
    int rc = 0;
    socklen_t l = sizeof *snd;
    if (set_int(fd, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE) < 0 ||
        getsockopt(fd, IPPROTO_TCP, TCP_QUEUE_SEQ, snd, &l) < 0)
        rc = -1;
    l = sizeof *rcv;
    if (rc == 0 && (set_int(fd, TCP_REPAIR_QUEUE, TCP_RECV_QUEUE) < 0 ||
                    getsockopt(fd, IPPROTO_TCP, TCP_QUEUE_SEQ, rcv, &l) < 0))
        rc = -1;
    struct tcp_repair_window w;
    l = sizeof w;
    *open = NO_WINDOW;
    if (rc == 0 && getsockopt(fd, IPPROTO_TCP, TCP_REPAIR_WINDOW, &w, &l) == 0) {
        uint32_t taken = *rcv - w.rcv_wup;
        *open = taken < w.rcv_wnd ? w.rcv_wnd - taken : 0;
    }
    return dsy_repair_off(fd) < 0 ? -1 : rc;
}

uint32_t dsy_clock(int fd) {
    int v = 0;
    socklen_t l = sizeof v;
    return getsockopt(fd, IPPROTO_TCP, TCP_TIMESTAMP, &v, &l) < 0 ? 0 : (uint32_t)v;
}

static uint16_t header_window(uint32_t open, unsigned int scale) {
    if (open == NO_WINDOW) return 502;
    uint64_t v = ((uint64_t)open + (1u << scale) - 1) >> scale;
    return (uint16_t)(v < 65535 ? v : 65535);
}

static uint16_t first_id(void) {
    uint8_t r[2];
    uint16_t id = os_rand_seed(r, sizeof r) ? 0 : (uint16_t)(r[0] << 8 | r[1]);
    return id ? id : 1;
}

static int queue_hello(int fd, const uint8_t *b, size_t len, size_t urgent, size_t *queued) {
    *queued = 0;
    if (set_int(fd, TCP_REPAIR, TCP_REPAIR_ON) < 0) return -1;
    if (set_int(fd, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE) == 0) {
        ssize_t k = urgent ? send(fd, b, urgent, MSG_OOB | MSG_NOSIGNAL) : 0;
        if (k == (ssize_t)urgent) {
            ssize_t rest = write(fd, b + urgent, len - urgent);
            k = rest < 0 ? -1 : k + rest;
        }
        if (k > 0) *queued = (size_t)k;
        if (k >= 0 && (size_t)k < len) errno = ETIMEDOUT;
    }
    int e = errno;
    if (dsy_repair_off(fd) < 0) return -1;
    errno = e;
    return 0;
}

static int write_all(int fd, const uint8_t *b, size_t n) {
    ssize_t k = write(fd, b, n);
    if (k == (ssize_t)n) return 0;
    if (k >= 0) errno = ETIMEDOUT;
    return -1;
}

struct wire {
    int fd, raw, sent;
    uint32_t tsecr;
    const struct dsy_dialed *at;
    struct sockaddr_in dst;
    const uint8_t *flight;
    const struct dsy_plan *plan;
    size_t end, queued;
};

static int put_wire(void *ctx, const uint8_t *frame, size_t n) {
    struct wire *w = ctx;
    if (sendto(w->raw, frame, n, 0, (const struct sockaddr *)&w->dst, sizeof w->dst) < 0) return -1;
    w->sent = 1;
    return 0;
}

static int put_hello(void *ctx) {
    struct wire *w = ctx;
    const struct dsy_pkt *k = w->plan->oob ? &w->plan->pkt[w->plan->oob - 1] : NULL;
    size_t n = k ? k->len : w->end, urgent = !k ? 0 : k->urgent > 1 ? k->urgent - 1u : 1;
    if (queue_hello(w->fd, k ? w->plan->buf + k->data : w->flight, n, urgent, &w->queued) < 0 || w->queued < n) return -1;
    w->queued = w->end;
    return 0;
}

static int put_ack(struct wire *w, const struct dsy_tuple *t) {
    static const struct dsy_pkt bare = {.rep = 1};
    struct dsy_tuple ack = *t;
    uint8_t frame[80];
    ack.flags = DSY_ACK;
    ack.ttl = w->at->ack_ttl;
    size_t n = dsy_frame(&ack, &bare, NULL, 0, 0, frame, sizeof frame);
    return sendto(w->raw, frame, n, 0, (const struct sockaddr *)&w->dst, sizeof w->dst) < 0 ? -1 : 0;
}

static int show_again(const struct wire *w) {
    int ttl = w->at->own_ttl;
    return ttl ? setsockopt(w->fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) : 0;
}

static int send_plan(struct wire *w, uint32_t mark, size_t n, const struct dsy_plan *plan, const struct dsy_hello *h) {
    uint32_t snd = 0, rcv = 0, open = NO_WINDOW;
    if (snapshot(w->fd, &snd, &rcv, &open) < 0) return -1;

    struct tcp_info ti;
    socklen_t til = sizeof ti;
    memset(&ti, 0, sizeof ti);
    if (getsockopt(w->fd, IPPROTO_TCP, TCP_INFO, &ti, &til) < 0) return -1;
    int ts_ok = (ti.tcpi_options & TCPI_OPT_TIMESTAMPS) != 0;

    uint32_t tsval = 0;
    if (ts_ok) {
        int v = 0;
        socklen_t vl = sizeof v;
        if (getsockopt(w->fd, IPPROTO_TCP, TCP_TIMESTAMP, &v, &vl) < 0) return -1;
        tsval = (uint32_t)v;
    }

    struct sockaddr_in src;
    socklen_t sl = sizeof src;
    if (getsockname(w->fd, (struct sockaddr *)&src, &sl) < 0) return -1;
    sl = sizeof w->dst;
    if (getpeername(w->fd, (struct sockaddr *)&w->dst, &sl) < 0) return -1;

    int ttl = w->at->own_ttl;
    socklen_t tl = sizeof ttl;
    if (!ttl && (getsockopt(w->fd, IPPROTO_IP, IP_TTL, &ttl, &tl) < 0 || ttl <= 0)) ttl = 64;

    if (!ts_ok)
        for (int i = 0; i < plan->n; i++)
            if (plan->pkt[i].ts_delta != 0) return DSY_ENOTS;

    struct dsy_tuple t;
    memset(&t, 0, sizeof t);
    t.saddr = src.sin_addr.s_addr;
    t.daddr = w->dst.sin_addr.s_addr;
    t.sport = src.sin_port;
    t.dport = w->dst.sin_port;
    t.snd_nxt = snd;
    t.rcv_nxt = rcv;
    t.tsval = tsval;
    t.ts_ok = (uint8_t)ts_ok;
    t.tsecr = w->tsecr;
    t.waited = tsval - w->at->connected;
    t.ttl = (uint8_t)ttl;
    t.snd_mss = ti.tcpi_snd_mss;
    t.snd_cwnd = ti.tcpi_snd_cwnd;
    t.window = w->at->window ? w->at->window : header_window(open, ti.tcpi_rcv_wscale);
    t.id = first_id();

    w->raw = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (w->raw < 0) return -1;
    if (mark != 0 && setsockopt(w->raw, SOL_SOCKET, SO_MARK, &mark, sizeof mark) < 0) {
        close(w->raw);
        return -1;
    }
    const struct dsy_sink to = {put_wire, put_hello, w};
    int rc = w->at->ack_ttl ? put_ack(w, &t) : 0;
    if (rc == 0) rc = dsy_emit(&t, plan, h, &to);
    if (rc == 0) rc = show_again(w);
    if (rc == 0 && w->queued < n) rc = write_all(w->fd, w->flight + w->queued, n - w->queued);
    int e = errno;
    close(w->raw);
    if (rc == -1 && e == EMSGSIZE) {
        if (!w->sent && !w->queued) return DSY_ESKIP;
        e = EIO;
    }
    errno = e;
    return rc;
}

static int failed_here(int fd) {
    int e = errno;
    struct tcp_info ti;
    socklen_t l = sizeof ti;
    memset(&ti, 0, sizeof ti);
    int up = getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &l) == 0 && ti.tcpi_state == TCP_ESTABLISHED;
    errno = e;
    return up && e != EAGAIN && e != ETIMEDOUT;
}

int dsy_play(int fd, uint32_t mark, const struct dsy_dialed *at, const uint8_t *flight, size_t n, const struct dsy_profile *p) {
    struct dsy_hello h;
    if (dsy_hello_parse(flight, n, &h) != 1) return DSY_ENOHOST;
    if (h.end > DSY_HELLO_MAX) return DSY_ESKIP;
    struct dsy_plan *plan = malloc(sizeof *plan);
    if (!plan) return DSY_ESKIP;
    struct wire w = {.fd = fd, .at = at, .tsecr = dsyttl_wanted(p) || at->own_ttl ? at->tsecr : 0, .flight = flight, .plan = plan, .end = h.end};
    int rc = dsy_plan_build(&h, p, plan), unknown = 0;
    if (rc == 0) {
        unknown = dsyttl_settle(plan, &h, at->ttl);
        rc = unknown < 0 ? DSY_ENOTTL : send_plan(&w, mark, n, plan, &h);
    }
    if (rc == DSY_ESPOILED && unknown) rc = DSY_ENOTTL;
    if (rc == -1 && failed_here(fd)) rc = DSY_ELOCAL;
    int e = errno;
    free(plan);
    if (rc) show_again(&w);
    errno = e;
    return rc;
}
