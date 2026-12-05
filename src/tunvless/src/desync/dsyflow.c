#include "dsyflow.h"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dsyframe.h"
#include "dsyhello.h"
#include "dsyplan.h"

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

static int set_int(int fd, int opt, int v) {
    return setsockopt(fd, IPPROTO_TCP, opt, &v, sizeof v);
}

static int snapshot(int fd, uint32_t *snd, uint32_t *rcv) {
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
    if (set_int(fd, TCP_REPAIR, TCP_REPAIR_OFF_NO_WP) < 0)
        if (set_int(fd, TCP_REPAIR, TCP_REPAIR_OFF) < 0) rc = -1;
    return rc;
}

static int queue_hello(int fd, const uint8_t *b, size_t len, size_t *queued) {
    *queued = 0;
    if (set_int(fd, TCP_REPAIR, TCP_REPAIR_ON) < 0) return -1;
    int rc = 0;
    if (set_int(fd, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE) == 0) {
        size_t w = 0;
        while (w < len) {
            ssize_t k = write(fd, b + w, len - w);
            if (k <= 0) break;
            w += (size_t)k;
        }
        *queued = w;
    }
    if (set_int(fd, TCP_REPAIR, TCP_REPAIR_OFF_NO_WP) < 0)
        if (set_int(fd, TCP_REPAIR, TCP_REPAIR_OFF) < 0) rc = -1;
    return rc;
}

static int write_all(int fd, const uint8_t *b, size_t n) {
    size_t o = 0;
    while (o < n) {
        ssize_t k = write(fd, b + o, n - o);
        if (k <= 0) return -1;
        o += (size_t)k;
    }
    return 0;
}

static int all_covered(const uint8_t *cov, size_t end) {
    for (size_t i = 0; i < end; i++)
        if (!cov[i]) return 0;
    return 1;
}

int dsy_play(int fd, uint32_t mark, const uint8_t *flight, size_t n,
             const struct dsy_profile *p) {
    struct dsy_hello h;
    if (dsy_hello_parse(flight, n, &h) != 1) return -2;
    if (h.end > 8192) {
        errno = EMSGSIZE;
        return -1;
    }

    struct dsy_plan plan;
    int pr = dsy_plan_build(&h, p, &plan);
    if (pr == DSY_ENOHOST) return -2;
    if (pr != 0) {
        errno = EINVAL;
        return -1;
    }

    uint32_t snd = 0, rcv = 0;
    if (snapshot(fd, &snd, &rcv) < 0) return -1;

    struct tcp_info ti;
    socklen_t til = sizeof ti;
    memset(&ti, 0, sizeof ti);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &til) < 0) return -1;
    int ts_ok = (ti.tcpi_options & TCPI_OPT_TIMESTAMPS) != 0;
    uint32_t pmtu = ti.tcpi_pmtu;

    uint32_t tsval = 0;
    if (ts_ok) {
        int v = 0;
        socklen_t vl = sizeof v;
        if (getsockopt(fd, IPPROTO_TCP, TCP_TIMESTAMP, &v, &vl) < 0) return -1;
        tsval = (uint32_t)v;
    }

    struct sockaddr_in src, dst;
    socklen_t sl = sizeof src;
    if (getsockname(fd, (struct sockaddr *)&src, &sl) < 0) return -1;
    sl = sizeof dst;
    if (getpeername(fd, (struct sockaddr *)&dst, &sl) < 0) return -1;

    int ttl = 0;
    socklen_t tl = sizeof ttl;
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &tl) < 0 || ttl <= 0) ttl = 64;

    uint16_t chunk = dsy_chunk(pmtu);
    if (chunk == 0) {
        errno = EMSGSIZE;
        return -1;
    }

    int needs_ts = 0, has_real = 0;
    for (int i = 0; i < plan.n; i++) {
        if (plan.pkt[i].ts_delta != 0) needs_ts = 1;
        if (!plan.pkt[i].fake) has_real = 1;
    }
    if (needs_ts && !ts_ok) return DSY_ENOTS;

    if (!has_real) {
        if (write_all(fd, flight, n) < 0) return -1;
        return 0;
    }

    struct dsy_tuple t;
    memset(&t, 0, sizeof t);
    t.saddr = src.sin_addr.s_addr;
    t.daddr = dst.sin_addr.s_addr;
    t.sport = src.sin_port;
    t.dport = dst.sin_port;
    t.snd_nxt = snd;
    t.rcv_nxt = rcv;
    t.tsval = tsval;
    t.ts_ok = (uint8_t)ts_ok;
    t.ttl = (uint8_t)ttl;

    int rfd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (rfd < 0) return -1;
    if (mark != 0) {
        if (setsockopt(rfd, SOL_SOCKET, SO_MARK, &mark, sizeof mark) < 0) {
            close(rfd);
            return -1;
        }
    }

    size_t end = h.end;
    uint8_t cov[8192];
    memset(cov, 0, end);
    int queued_once = 0;
    size_t queued = 0;
    uint8_t frame[1600];
    int err = 0;

    for (int i = 0; i < plan.n && !err; i++) {
        struct dsy_pkt *pk = &plan.pkt[i];
        const uint8_t *payload = plan.buf + pk->data;

        if (!pk->fake && !queued_once) {
            int64_t soff = pk->off >= 0x80000000u ? (int64_t)pk->off - 0x100000000LL
                                                  : (int64_t)pk->off;
            for (size_t j = 0; j < pk->len; j++) {
                int64_t pos = soff + (int64_t)j;
                if (pos < 0 || (size_t)pos >= end) continue;
                if (payload[j] == flight[pos]) cov[pos] = 1;
            }
            if (all_covered(cov, end)) {
                if (queue_hello(fd, flight, end, &queued) < 0) {
                    err = 1;
                    break;
                }
                queued_once = 1;
            }
        }

        for (uint32_t rel = 0; rel < pk->len;) {
            uint16_t sub = (uint16_t)(pk->len - rel);
            if (sub > chunk) sub = chunk;
            size_t fl = dsy_frame(&t, pk, payload + rel, sub, rel, frame, sizeof frame);
            if (fl == 0) {
                errno = EMSGSIZE;
                err = 1;
                break;
            }
            if (sendto(rfd, frame, fl, 0, (struct sockaddr *)&dst, sizeof dst) < 0) {
                err = 1;
                break;
            }
            rel += sub;
        }
    }

    close(rfd);
    if (err) return -1;

    if (queued_once) {
        if (queued < n && write_all(fd, flight + queued, n - queued) < 0) return -1;
    } else {
        if (write_all(fd, flight, n) < 0) return -1;
    }
    return 0;
}
