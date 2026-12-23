#include "dsytry.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include "dsyflow.h"
#include "dsyhello.h"
#include "dsylprobe.h"
#include "dsyudp.h"
#include "dsyuser.h"
#include "sockmark.h"
#include "tls13.h"

enum { UNPROVEN = 2 };

uint64_t dsyt_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int dsyt_wait(int stop_fd, int fd, short ev, int ms) {
    struct pollfd p[2] = {{.fd = stop_fd, .events = POLLIN}, {.fd = fd, .events = ev}};
    uint64_t due = dsyt_now_ms() + (uint64_t)(ms > 0 ? ms : 0);
    for (;;) {
        uint64_t now = dsyt_now_ms();
        int left = now >= due ? 0 : (int)(due - now);
        int r = poll(p, fd >= 0 ? 2 : 1, left);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return 0;
        if (p[0].revents) return -1;
        if (r > 0 && fd >= 0 && p[1].revents) return 1;
        if (left == 0) return 0;
    }
}

int dsyt_dial(int stop_fd, int udp, const uint8_t addr[4], uint16_t port, int read_ttl, struct dsy_dialed *at, int *fd_out) {
    *fd_out = -1;
    int fd = socket(AF_INET, (udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno ? errno : EMFILE;
    if (tr_sock_prepare(fd) != 0) {
        close(fd);
        return EPERM;
    }
    int one = 1;
    if (!udp) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    memcpy(&a.sin_addr, addr, 4);
    int err = 0, raw = read_ttl && !udp ? dsyttl_open(tr_sock_prepare, addr, port) : -1;
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        err = errno;
        if (err == EINPROGRESS) {
            int w = dsyt_wait(stop_fd, fd, POLLOUT, DSYT_TRIAL_MS);
            if (w <= 0) {
                err = w ? EINTR : ETIMEDOUT;
            } else {
                socklen_t sl = sizeof err;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &sl) != 0) err = errno;
            }
        }
    }
    if (!udp) dsyttl_read(raw, fd, at);
    if (err) {
        close(fd);
        return err;
    }
    if (!udp) at->connected = dsy_clock(fd);
    *fd_out = fd;
    return 0;
}

int dsyt_send_all(int stop_fd, int fd, const uint8_t *p, size_t n) {
    uint64_t due = dsyt_now_ms() + DSYT_TRIAL_MS;
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w > 0) {
            p += w;
            n -= (size_t)w;
            continue;
        }
        if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        uint64_t now = dsyt_now_ms();
        if (now >= due) return -1;
        int r = dsyt_wait(stop_fd, fd, POLLOUT, (int)(due - now));
        if (r < 0) return -2;
        if (r == 0) return -1;
    }
    return 0;
}

static int read_by(int stop_fd, int fd, uint64_t due, uint8_t *b, size_t cap, const char **reason) {
    for (;;) {
        ssize_t r = recv(fd, b, cap, 0);
        if (r > 0) return (int)r;
        if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            *reason = "rst";
            return -1;
        }
        uint64_t now = dsyt_now_ms();
        int w = now >= due ? 0 : dsyt_wait(stop_fd, fd, POLLIN, (int)(due - now));
        if (w < 0) return -2;
        if (w == 0) {
            *reason = "silent";
            return -1;
        }
    }
}

struct answer {
    int stop_fd, fd, lost;
    uint64_t due;
    const uint8_t *head;
    size_t n;
    const char **reason;
    struct tls13 t;
};

static long answer_rd(void *u, unsigned char *b, size_t cap) {
    struct answer *a = u;
    if (a->t.opened) return -1;
    if (a->n) {
        size_t n = a->n < cap ? a->n : cap;
        memcpy(b, a->head, n);
        a->head += n;
        a->n -= n;
        return (long)n;
    }
    int r = read_by(a->stop_fd, a->fd, a->due, b, cap, a->reason);
    if (r < 0) a->lost = r;
    return r;
}

static long answer_wr(void *u, const unsigned char *b, size_t n) {
    (void)u;
    (void)b;
    (void)n;
    return -1;
}

static int heard_us(int stop_fd, int fd, uint64_t due, const struct dsyl_hello *h, const uint8_t *head, size_t n,
                    const char **reason) {
    struct answer *a = calloc(1, sizeof *a);
    *reason = "memory";
    if (!a) return -1;
    a->stop_fd = stop_fd;
    a->fd = fd;
    a->due = due;
    a->head = head;
    a->n = n;
    a->reason = reason;
    struct tls13_io io = {.rd = answer_rd, .wr = answer_wr, .u = a};
    struct tls13_auth auth = {.mlkem_dk = h->keys.mlkem_dk};
    *reason = "decoy";
    int rc = tls13_handshake_io(&a->t, &io, h->b, h->n, h->keys.priv, &auth);
    if (rc == TLS13_EIO && !a->lost) *reason = "memory";
    int v = a->t.opened ? 1 : rc == TLS13_EHRR ? UNPROVEN : a->lost ? a->lost : -1;
    tls13_free(&a->t);
    free(a);
    return v;
}

static int answered(int stop_fd, int fd, const struct dsyl_hello *h, const char **reason) {
    uint8_t buf[DSY_ANSWER_MAX];
    size_t got = 0;
    uint64_t due = dsyt_now_ms() + DSYT_TRIAL_MS;
    while (got < sizeof buf) {
        int r = read_by(stop_fd, fd, due, buf + got, sizeof buf - got, reason);
        if (r < 0) return r;
        got += (size_t)r;
        int v = dsyl_tls_verdict(h->b, h->n, buf, got, reason);
        if (v < 0) return v;
        if (v) return dsy_answer_provable(buf, got) ? heard_us(stop_fd, fd, due, h, buf, got, reason) : UNPROVEN;
    }
    return UNPROVEN;
}

int dsyt_reply(int stop_fd, int fd, const struct dsyl_hello *h, const struct dsy_profile *played, const char **reason) {
    int v = answered(stop_fd, fd, h, reason);
    if (v != UNPROVEN) return v;
    if (!played || !dsy_decoy_may_arrive(played)) return 1;
    *reason = "unproven";
    return -1;
}

int dsyt_qplay(int fd, uint32_t mark, struct dsyt_qprobe *b, int slot, const struct dsy_profile *own) {
    int ttl = 64, mtu = 0;
    socklen_t sl = sizeof ttl;
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &sl) != 0) ttl = 64;
    sl = sizeof mtu;
    if (getsockopt(fd, IPPROTO_IP, IP_MTU, &mtu, &sl) != 0 || mtu <= 0) mtu = 1500;
    const uint8_t *held[2] = {b->init[0], b->init[1]};
    if (own ? dsy_udp_plan(own, held, b->init_n, 2, ttl, mtu, &b->plan)
            : dsyq_slot_plan(slot, held, b->init_n, 2, ttl, mtu, &b->plan))
        return 1;
    return dsy_udp_send(fd, mark, &b->plan, ttl) ? -1 : 0;
}

int dsyt_qreply(int stop_fd, int fd, struct dsyt_qprobe *b, const char **reason) {
    uint64_t due = dsyt_now_ms() + DSYT_TRIAL_MS;
    for (;;) {
        ssize_t r = recv(fd, b->rx, sizeof b->rx, 0);
        if (r >= 0) {
            if (dsyq_server_answer(&b->qi, b->rx, (size_t)r)) return 1;
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            *reason = "icmp";
            return -1;
        }
        uint64_t now = dsyt_now_ms();
        int w = now >= due ? 0 : dsyt_wait(stop_fd, fd, POLLIN, (int)(due - now));
        if (w < 0) return -2;
        if (w == 0) {
            *reason = "silent";
            return -1;
        }
    }
}
