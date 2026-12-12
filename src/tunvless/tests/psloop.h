#ifndef STEER_TESTS_PSLOOP_H
#define STEER_TESTS_PSLOOP_H

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "pstream.h"

static uint64_t psloop_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

struct psloop_fd {
    struct pstream base;
    int fd;
};

static int psloop_wait(int fd, short ev, uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    for (;;) {
        if (stop && stop(ud)) return PSTREAM_ECANCEL;
        uint64_t now = psloop_now_ms();
        if (now >= dl_ms) return PSTREAM_ETIMEOUT;
        uint64_t rem = dl_ms - now;
        int wait = rem > 50 ? 50 : (int)rem;
        struct pollfd p = { .fd = fd, .events = ev };
        int r = poll(&p, 1, wait);
        if (r > 0) return 0;
        if (r < 0 && errno != EINTR) return -1;
    }
}

static int psloop_write(struct pstream *base, const unsigned char *buf, size_t n,
                        uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    struct psloop_fd *s = (struct psloop_fd *)base;
    size_t off = 0;
    while (off < n) {
        int rc = psloop_wait(s->fd, POLLOUT, dl_ms, stop, ud);
        if (rc) return rc;
        ssize_t w = send(s->fd, buf + off, n - off, MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int psloop_read(struct pstream *base, unsigned char *buf, size_t cap, size_t *got,
                       uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    struct psloop_fd *s = (struct psloop_fd *)base;
    *got = 0;
    for (;;) {
        int rc = psloop_wait(s->fd, POLLIN, dl_ms, stop, ud);
        if (rc) return rc;
        ssize_t r = recv(s->fd, buf, cap, 0);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            return -1;
        }
        *got = (size_t)r;
        return 0;
    }
}

static void psloop_close(struct pstream *base) {
    struct psloop_fd *s = (struct psloop_fd *)base;
    if (s->fd >= 0) close(s->fd);
    free(s);
}

static const struct pstream_ops psloop_ops = {
    .write = psloop_write,
    .read = psloop_read,
    .close = psloop_close,
};

static struct pstream *psloop_dial(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(port) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    (void)connect(fd, (struct sockaddr *)&sa, sizeof sa);
    struct psloop_fd *ps = calloc(1, sizeof *ps);
    if (!ps) { close(fd); return NULL; }
    ps->base.ops = &psloop_ops;
    ps->fd = fd;
    return &ps->base;
}

#endif
