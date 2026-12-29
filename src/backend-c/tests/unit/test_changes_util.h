#ifndef TEST_CHANGES_UTIL_H
#define TEST_CHANGES_UTIL_H

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
    bool ended;
    size_t len, at;
    void (*step)(int ms);
    char buf[262144];
} chg_t;

static inline int64_t chg_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static inline bool chg_open(chg_t *c, int fd, void (*step)(int ms), const char *query)
{
    memset(c, 0, sizeof *c);
    c->fd = fd;
    c->step = step;
    char req[256];
    int n = snprintf(req, sizeof req, "GET /api/v1/system/changes%s HTTP/1.1\r\nHost: x\r\n\r\n", query);
    return fd >= 0 && send(fd, req, (size_t)n, MSG_NOSIGNAL) == n;
}

static inline void chg_read(chg_t *c)
{
    while (!c->ended) {
        ssize_t n = recv(c->fd, c->buf + c->len, sizeof c->buf - 1 - c->len, MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            return;
        }
        if (n <= 0) {
            c->ended = true;
            return;
        }
        c->len += (size_t)n;
        c->buf[c->len] = 0;
    }
}

static inline const char *chg_next(chg_t *c, int ms)
{
    static char parts[256];
    int64_t end = chg_now() + ms;
    for (;;) {
        chg_read(c);
        const char *d = strstr(c->buf + c->at, "data: ");
        const char *e = d != NULL ? strstr(d, "\n\n") : NULL;
        if (e != NULL) {
            snprintf(parts, sizeof parts, "%.*s", (int)(e - d - 6), d + 6);
            c->at = (size_t)(e + 2 - c->buf);
            return parts;
        }
        if (c->ended || chg_now() >= end) {
            return c->ended ? "ended" : "nothing";
        }
        c->step(5);
    }
}

static inline bool chg_until(chg_t *c, const char *want, int ms)
{
    int64_t end = chg_now() + ms;
    while (chg_now() < end) {
        if (strcmp(chg_next(c, (int)(end - chg_now())), want) == 0) {
            return true;
        }
    }
    return false;
}

#endif
