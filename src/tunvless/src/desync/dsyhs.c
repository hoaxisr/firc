#include "dsyhs.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dsyblob.h"
#include "dsyflow.h"
#include "dsywait.h"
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
#ifndef TCP_SEND_QUEUE
#define TCP_SEND_QUEUE 2
#endif
#ifndef TCPI_OPT_TIMESTAMPS
#define TCPI_OPT_TIMESTAMPS 1
#endif
#ifndef TCPI_OPT_SACK
#define TCPI_OPT_SACK 2
#endif
#ifndef TCPI_OPT_WSCALE
#define TCPI_OPT_WSCALE 4
#endif

#define SYN_SEGMENTS 20
#define RETRANSMIT_MS 800
#define HEADERS 40
#define PROBES 3
#define TICK_MS 12
#define TICK_POLL_US 100
#define WARM_MS (DSYHS_WARM_MS - DSYHS_MS)
#define WARM_DIAL_MS (DSYHS_WARM_LEAST_MS - WARM_ANSWER_MS)
#define WARM_ANSWER_MS 1000
#define WARM_ANSWER 150
#define WARM_GAP_MS 10
#define SECOND_ANSWER_MS 30

enum { KNOWN = 1 << 16, OPTIONS = 1 << 8 };

int dsyhs_first_ack(const struct dsy_profile *p, int ttl, struct dsy_dialed *at) {
    int seen = 0;
    at->window = 0;
    for (int i = 0; i < p->nstages; i++) {
        if (p->stage[i].kind == DSY_PKTMOD) seen = p->stage[i].odd.ttl;
        if (p->stage[i].kind == DSY_WSSIZE && p->stage[i].wsize) at->window = p->stage[i].wsize;
    }
    at->ack_ttl = (uint8_t)(!at->window ? 0 : seen ? seen : ttl);
    at->own_ttl = (uint8_t)(at->window || seen ? ttl : 0);
    return at->window ? 1 : seen;
}

static int sends_syn(const struct dsy_profile *p) {
    for (int i = 0; i < p->nstages; i++)
        if (dsy_in_handshake(&p->stage[i]) && p->stage[i].kind != DSY_PKTMOD) return 1;
    return 0;
}

static int random_id(uint16_t *id) {
    if (os_rand_seed((unsigned char *)id, sizeof *id)) {
        errno = EIO;
        return -1;
    }
    if (!*id) *id = 1;
    return 0;
}

static int put_syn(const struct dsy_tuple *t, const struct dsy_stage *s, const uint8_t *data, size_t n, const struct dsy_sink *to) {
    uint8_t frame[1600];
    struct dsy_pkt k = {.rep = 1};
    size_t len;
    struct dsy_tuple at = *t;
    if (s) {
        if (s->kind == DSY_SEND && s->ip_id == DSY_ID_ZERO) at.id = 0;
        if (s->kind == DSY_SEND && s->ip_id == DSY_ID_RND && random_id(&at.id)) return -1;
        k.ts_delta = s->tcp_ts;
        k.md5 = s->tcp_md5;
        k.ts_up = s->ts_up;
        k.odd = s->odd;
        k.rep = s->repeats ? s->repeats : 1;
    }
    len = n <= UINT16_MAX ? dsy_frame(&at, &k, data, (uint16_t)n, 0, frame, sizeof frame) : 0;
    if (!len) {
        errno = EMSGSIZE;
        return -1;
    }
    for (int r = 0; r < k.rep; r++)
        if (to->frame(to->ctx, frame, len)) return -1;
    return 0;
}

int dsyhs_syns(const struct dsy_profile *p, const struct dsy_tuple *t, const struct dsy_sink *to) {
    struct dsy_tuple at = *t;
    int changed = 0, replaced = 0;
    for (int i = 0; i < p->nstages; i++) {
        const struct dsy_stage *s = &p->stage[i];
        if (s->kind == DSY_WSSIZE) {
            if (s->wsize) at.window = s->wsize;
            if (s->scaled && at.scaled && s->scale < at.scale) at.scale = s->scale;
            changed = 1;
        } else if (s->kind == DSY_SEND) {
            if (put_syn(&at, s, NULL, 0, to)) return -1;
        } else if (s->kind == DSY_SYNDATA) {
            uint8_t *data = malloc(DSY_BLOB_MAX);
            size_t n = 0;
            int built = data && !dsy_blob(NULL, s->blob, s->sni, s->mods, data, DSY_BLOB_MAX, &n);
            int rc = built ? put_syn(&at, s, data, n, to) : -1, e = built ? errno : EIO;
            free(data);
            errno = e;
            if (rc) return -1;
            replaced = 1;
        }
    }
    return changed && !replaced ? put_syn(&at, NULL, NULL, 0, to) : 0;
}

static int own_options(void) {
    static int known, missed;
    int got = __atomic_load_n(&known, __ATOMIC_RELAXED);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t l = sizeof a;
    struct tcp_info ti = {0};
    if (got) return got;
    int ear = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    struct pollfd up = {fd, POLLOUT, 0};
    if (ear >= 0 && fd >= 0 && !bind(ear, (struct sockaddr *)&a, sizeof a) && !listen(ear, 1) &&
        !getsockname(ear, (struct sockaddr *)&a, &l) && (!connect(fd, (struct sockaddr *)&a, sizeof a) || errno == EINPROGRESS) &&
        poll(&up, 1, RETRANSMIT_MS) == 1) {
        l = sizeof ti;
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &l) == 0 && ti.tcpi_state == TCP_ESTABLISHED) {
            got = KNOWN | ti.tcpi_options * OPTIONS | ti.tcpi_rcv_wscale;
        }
    }
    int measured = got != 0;
    if (!measured) got = KNOWN | (TCPI_OPT_TIMESTAMPS | TCPI_OPT_SACK | TCPI_OPT_WSCALE) * OPTIONS | 7;
    if (measured || __atomic_add_fetch(&missed, 1, __ATOMIC_RELAXED) >= PROBES) __atomic_store_n(&known, got, __ATOMIC_RELAXED);
    if (ear >= 0) close(ear);
    if (fd >= 0) close(fd);
    return got;
}

static int set_int(int fd, int level, int opt, int v) { return setsockopt(fd, level, opt, &v, sizeof v); }

static int route(const struct sockaddr_in *dst, int (*prepare)(int fd), struct sockaddr_in *src, int *mtu) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    socklen_t l = sizeof *src, ml = sizeof *mtu;
    if (fd < 0) return -1;
    int rc = prepare(fd) || connect(fd, (const struct sockaddr *)dst, sizeof *dst) || getsockname(fd, (struct sockaddr *)src, &l) ||
                     getsockopt(fd, IPPROTO_IP, IP_MTU, mtu, &ml)
                 ? -1
                 : 0;
    int e = errno;
    close(fd);
    errno = e;
    return rc;
}

static int choose_number(int fd, uint32_t *isn) {
    if (os_rand_seed((unsigned char *)isn, sizeof *isn)) {
        errno = EIO;
        return -1;
    }
    if (!*isn) *isn = 1;
    if (set_int(fd, IPPROTO_TCP, TCP_REPAIR, 1)) return -1;
    int rc = set_int(fd, IPPROTO_TCP, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE);
    if (!rc) rc = setsockopt(fd, IPPROTO_TCP, TCP_QUEUE_SEQ, isn, sizeof *isn);
    int e = errno;
    if (dsy_repair_off(fd)) return -1;
    errno = e;
    return rc;
}

struct out {
    int raw;
    const struct sockaddr_in *dst;
};

static int put_raw(void *ctx, const uint8_t *b, size_t n) {
    const struct out *o = ctx;
    return sendto(o->raw, b, n, 0, (const struct sockaddr *)o->dst, sizeof *o->dst) < 0 ? -1 : 0;
}

static uint32_t fresh_tick(int fd) {
    uint32_t was = dsy_clock(fd), now = was;
    uint64_t due = dsyt_now_ms() + TICK_MS;
    while (now == was && dsyt_now_ms() < due) {
        usleep(TICK_POLL_US);
        now = dsy_clock(fd);
    }
    return now;
}

static int send_syns(int fd, const struct dsy_profile *p, const struct sockaddr_in *dst, int (*prepare)(int fd), int ttl) {
    struct sockaddr_in src = {0};
    socklen_t l = sizeof src;
    int mtu = 0, own = own_options();
    struct dsy_tuple t = {.flags = DSY_SYN, .ttl = (uint8_t)ttl, .ts_ok = own / OPTIONS & TCPI_OPT_TIMESTAMPS ? 1 : 0,
                          .sack = own / OPTIONS & TCPI_OPT_SACK ? 1 : 0, .scaled = own / OPTIONS & TCPI_OPT_WSCALE ? 1 : 0,
                          .scale = (uint8_t)(own % OPTIONS)};
    if (route(dst, prepare, &src, &mtu)) return -1;
    src.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&src, sizeof src) || getsockname(fd, (struct sockaddr *)&src, &l) || choose_number(fd, &t.snd_nxt))
        return -1;
    if (random_id(&t.id)) return -1;
    t.saddr = src.sin_addr.s_addr;
    t.daddr = dst->sin_addr.s_addr;
    t.sport = src.sin_port;
    t.dport = dst->sin_port;
    t.syn_mss = (uint16_t)(mtu > HEADERS ? mtu - HEADERS : 536);
    t.window = (uint16_t)(t.syn_mss * SYN_SEGMENTS < UINT16_MAX ? t.syn_mss * SYN_SEGMENTS : UINT16_MAX);
    struct out o = {socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW), dst};
    if (o.raw < 0) return -1;
    const struct dsy_sink to = {.frame = put_raw, .ctx = &o};
    int rc = prepare(o.raw);
    if (!rc) {
        t.tsval = fresh_tick(fd);
        rc = dsyhs_syns(p, &t, &to);
    }
    int e = errno;
    close(o.raw);
    errno = e;
    return rc;
}

static int left(uint64_t due, int ms) {
    uint64_t now = dsyt_now_ms();
    return now >= due ? 0 : due - now < (uint64_t)ms ? (int)(due - now) : ms;
}

static int open_up(int stop_fd, int fd, const struct dsy_profile *p, const uint8_t addr[4], uint16_t port,
                  int (*prepare)(int fd), int ms, struct dsy_dialed *at) {
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = 0};
    int ttl = 64, hide, err = 0, fl = fcntl(fd, F_GETFL, 0), first = ms < RETRANSMIT_MS ? ms : RETRANSMIT_MS;
    uint64_t due = dsyt_now_ms() + (uint64_t)ms;
    struct tcp_info ti = {0};
    socklen_t l = sizeof ttl, il = sizeof ti;
    memcpy(&dst.sin_addr, addr, 4);
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &l) || ttl <= 0) ttl = 64;
    hide = dsyhs_first_ack(p, ttl, at);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return errno;
    if ((hide == 1 && set_int(fd, IPPROTO_TCP, TCP_QUICKACK, 0)) || (sends_syn(p) && send_syns(fd, p, &dst, prepare, ttl))) return errno;
    if (connect(fd, (struct sockaddr *)&dst, sizeof dst) && errno != EINPROGRESS) return errno;
    if (hide && set_int(fd, IPPROTO_IP, IP_TTL, hide)) return errno;
    int up = dsyt_wait(stop_fd, fd, POLLOUT, first);
    if (!up) {
        if (hide && set_int(fd, IPPROTO_IP, IP_TTL, ttl)) return errno;
        up = dsyt_wait(stop_fd, fd, POLLOUT, ms - first);
        if (hide && set_int(fd, IPPROTO_IP, IP_TTL, hide)) return errno;
    }
    if (up <= 0) return up ? EINTR : ETIMEDOUT;
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &il)) return errno;
    if (ti.tcpi_state != TCP_ESTABLISHED && ti.tcpi_state != TCP_CLOSE_WAIT) {
        l = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l)) return errno;
        return err ? err : ECONNRESET;
    }
    if (at->window && dsyt_wait(stop_fd, -1, 0, left(due, SECOND_ANSWER_MS)) < 0) return EINTR;
    return fcntl(fd, F_SETFL, fl) < 0 ? errno : 0;
}

int dsyhs_connect(int stop_fd, int fd, const struct dsy_profile *p, const uint8_t addr[4], uint16_t port,
                  int (*prepare)(int fd), int ms, struct dsy_dialed *at) {
    struct dsy_dialed as = {0};
    dsyhs_first_ack(p, 1, &as);
    int raw = as.own_ttl || dsyttl_wanted(p) ? dsyttl_open(prepare, addr, port) : -1;
    *at = (struct dsy_dialed){0};
    int rc = open_up(stop_fd, fd, p, addr, port, prepare, ms, at);
    dsyttl_read(raw, fd, at);
    return rc;
}

static int reusable(int (*prepare)(int fd), int type, int *fd) {
    struct timeval tv = {.tv_sec = 1};
    *fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | type, 0);
    if (*fd < 0) return errno;
    if (prepare(*fd)) return EPERM;
    if (setsockopt(*fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) || set_int(*fd, SOL_SOCKET, SO_REUSEADDR, 1)) return errno;
    return 0;
}

static int hear(int stop_fd, int fd, int ms) {
    uint64_t due = dsyt_now_ms() + (uint64_t)ms;
    size_t got = 0;
    while (got < WARM_ANSWER) {
        uint8_t b[256];
        ssize_t r = recv(fd, b, sizeof b, MSG_DONTWAIT);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r == 0 || (errno != EAGAIN && errno != EINTR)) return got ? 0 : ECONNRESET;
        int up = dsyt_wait(stop_fd, fd, POLLIN, left(due, ms));
        if (up < 0) return EINTR;
        if (!up) return got ? 0 : ETIMEDOUT;
    }
    return 0;
}

static int warm_port(int stop_fd, int fd, const struct dsy_profile *p, uint32_t mark, const uint8_t addr[4], uint16_t port,
                     const uint8_t *hello, size_t n, int (*prepare)(int fd), uint64_t due, uint8_t *alive, struct dsy_dialed *at) {
    struct dsy_hello h;
    if (dsy_hello_parse(hello, n, &h) == 1) n = h.end;
    int err = dsyhs_connect(stop_fd, fd, p, addr, port, prepare, left(due, WARM_DIAL_MS), at);
    if (err) return err;
    *alive = 1;
    at->connected = dsy_clock(fd);
    int rc = dsy_play(fd, mark, at, hello, n, p);
    if (rc) return rc == -1 ? ECONNRESET : rc;
    return hear(stop_fd, fd, left(due, WARM_ANSWER_MS));
}

static int follow(int stop_fd, int *first, int fd, const struct dsy_profile *p, const uint8_t addr[4], uint16_t port,
                  int (*prepare)(int fd), uint64_t end, struct dsy_dialed *at) {
    struct sockaddr_in us;
    socklen_t l = sizeof us;
    if (getsockname(*first, (struct sockaddr *)&us, &l) || set_int(*first, SOL_SOCKET, SO_REUSEADDR, 1)) return errno;
    if (bind(fd, (struct sockaddr *)&us, sizeof us)) return ECONNRESET;
    close(*first);
    *first = -1;
    if (dsyt_wait(stop_fd, -1, 0, WARM_GAP_MS) < 0) return EINTR;
    int err = dsyhs_connect(stop_fd, fd, p, addr, port, prepare, left(end, DSYHS_MS), at);
    return err == EADDRNOTAVAIL ? ECONNRESET : err;
}

int dsyhs_warm(int stop_fd, const struct dsy_profile *p, uint32_t mark, const uint8_t addr[4], uint16_t port,
               const uint8_t *hello, size_t n, int (*prepare)(int fd), int ms, struct dsy_dialed *at, int *fd) {
    const struct linger reset = {1, 0};
    uint64_t end = dsyt_now_ms() + (uint64_t)ms, due = end - (uint64_t)(ms > WARM_MS ? ms - WARM_MS : 0);
    int err = ETIMEDOUT;
    uint8_t alive = 0;
    struct dsy_profile rest;
    dsy_warmed(p, &rest);
    *at = (struct dsy_dialed){0};
    *fd = -1;
    for (int i = 0; i < 2 && left(due, 1) && err > 0 && err != EINTR; i++) {
        int first = -1;
        err = reusable(prepare, 0, &first);
        if (!err && setsockopt(first, SOL_SOCKET, SO_LINGER, &reset, sizeof reset)) err = errno;
        if (!err) err = warm_port(stop_fd, first, p, mark, addr, port, hello, n, prepare, due, &alive, at);
        if (!err) err = reusable(prepare, SOCK_NONBLOCK, fd);
        if (!err) err = follow(stop_fd, &first, *fd, &rest, addr, port, prepare, end, at);
        if (first >= 0) close(first);
        if (!err) break;
        if (*fd >= 0) close(*fd);
        *fd = -1;
    }
    at->alive = alive;
    return err;
}
