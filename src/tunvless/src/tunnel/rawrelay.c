#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rawrelay.h"

#define RAW_SPLICE_CHUNK (64 * 1024)
#define RAW_PIPE_RETRY_MS 1000

static void pipe_close(struct raw_pipe *p) {
    if (!p->open) return;
    close(p->fd[0]);
    close(p->fd[1]);
    p->open = p->busy = 0;
}

void raw_pool_close(struct raw_pool *pool) {
    for (unsigned i = 0; i < RAW_PIPES; i++) pipe_close(&pool->pipes[i]);
}

static void disable_splice(struct raw_pool *pool) {
    pool->limit = 0;
    for (unsigned i = 0; i < RAW_PIPES; i++)
        if (!pool->pipes[i].busy) pipe_close(&pool->pipes[i]);
}

static uint8_t pipe_take(struct raw_pool *pool, uint64_t now_ms) {
    struct raw_pipe *vacant = NULL;
    for (unsigned i = 0; i < pool->limit; i++) {
        struct raw_pipe *p = &pool->pipes[i];
        if (p->busy) continue;
        if (p->open) {
            p->busy = 1;
            return (uint8_t)(i + 1);
        }
        if (!vacant) vacant = p;
    }
    if (!vacant || now_ms < pool->retry_ms) return 0;
    int rc;
    do { rc = pipe2(vacant->fd, O_NONBLOCK | O_CLOEXEC); } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        if (errno == ENOSYS || errno == EINVAL || errno == EPERM) disable_splice(pool);
        else pool->retry_ms = now_ms + RAW_PIPE_RETRY_MS;
        return 0;
    }
    vacant->open = vacant->busy = 1;
    return (uint8_t)(vacant - pool->pipes + 1);
}

static void pipe_put(struct raw_pool *pool, struct raw_leg *leg) {
    if (!leg->pipe) return;
    struct raw_pipe *p = &pool->pipes[leg->pipe - 1];
    if (leg->pipe_n || !pool->limit) pipe_close(p);
    else p->busy = 0;
    leg->pipe = 0;
    leg->pipe_n = 0;
}

void raw_leg_close(struct raw_pool *pool, struct raw_leg *leg) {
    pipe_put(pool, leg);
    free(leg->tail);
    *leg = (struct raw_leg){0};
}

static int get_status(int fd) {
    int flags;
    do { flags = fcntl(fd, F_GETFL); } while (flags < 0 && errno == EINTR);
    return flags;
}

static int set_status(int fd, int flags) {
    int rc;
    do { rc = fcntl(fd, F_SETFL, flags); } while (rc < 0 && errno == EINTR);
    return rc;
}

int raw_fd_nonblock(int fd) {
    int flags = get_status(fd);
    if (flags < 0) return -1;
    return flags & O_NONBLOCK ? 0 : set_status(fd, flags | O_NONBLOCK);
}

static int again(int err) { return err == EAGAIN || err == EWOULDBLOCK; }

static int splice_can_run(const struct raw_pool *pool, const struct raw_leg *leg, uint64_t now_ms) {
    return pool->limit && !leg->copy_only && now_ms >= pool->copy_until_ms;
}

static int copy_on_splice_error(struct raw_pool *pool, struct raw_leg *leg, int err, uint64_t now_ms) {
    if (err == ENOMEM || err == ENOBUFS) {
        pool->copy_until_ms = now_ms + RAW_PIPE_RETRY_MS;
        return 1;
    }
    if (err == ENOSYS || err == EPERM) disable_splice(pool);
    else if (err != EINVAL && err != EOPNOTSUPP) return 0;
    leg->copy_only = 1;
    return 1;
}

static ssize_t transfer_pipe(int from, int to, size_t n) {
    ssize_t rc;
    do { rc = splice(from, NULL, to, NULL, n, SPLICE_F_NONBLOCK); } while (rc < 0 && errno == EINTR);
    return rc;
}

static ssize_t write_socket(int fd, const unsigned char *buf, size_t n) {
    ssize_t rc;
    do { rc = send(fd, buf, n, MSG_DONTWAIT | MSG_NOSIGNAL); } while (rc < 0 && errno == EINTR);
    return rc;
}

static ssize_t read_copy(struct raw_leg *leg, const struct raw_pipe *p, int src,
                         unsigned char *buf, size_t n) {
    ssize_t rc;
    if (leg->pipe_n) {
        if (n > leg->pipe_n) n = leg->pipe_n;
        do { rc = read(p->fd[0], buf, n); } while (rc < 0 && errno == EINTR);
        if (rc > 0) leg->pipe_n -= (unsigned)rc;
    } else {
        do { rc = recv(src, buf, n, MSG_DONTWAIT); } while (rc < 0 && errno == EINTR);
    }
    return rc;
}

static enum raw_result relay_bytes(struct raw_pool *pool, struct raw_leg *leg, int src, int dst,
                                   uint64_t now_ms, size_t budget, unsigned char *buf, struct raw_moved *moved) {
    while (moved->total < budget) {
        size_t room = budget - moved->total;
        if (leg->tail_n) {
            size_t left = leg->tail_n - leg->tail_off;
            if (left > room) left = room;
            ssize_t n = write_socket(dst, leg->tail + leg->tail_off, left);
            if (n <= 0) return n < 0 && again(errno) ? RAW_WAIT : RAW_WRITE_ERR;
            leg->tail_off += (uint16_t)n;
            moved->total += (size_t)n;
            if (leg->tail_off != leg->tail_n) continue;
            free(leg->tail);
            leg->tail = NULL;
            leg->tail_off = leg->tail_n = 0;
            continue;
        }

        struct raw_pipe *p = leg->pipe ? &pool->pipes[leg->pipe - 1] : NULL;
        if (p && splice_can_run(pool, leg, now_ms)) {
            if (leg->pipe_n) {
                size_t len = leg->pipe_n < room ? leg->pipe_n : room;
                ssize_t n = transfer_pipe(p->fd[0], dst, len);
                if (n > 0) {
                    leg->pipe_n -= (unsigned)n;
                    moved->total += (size_t)n;
                    moved->spliced += (size_t)n;
                    continue;
                }
                if (n < 0 && again(errno)) return RAW_WAIT;
                if (!n || !copy_on_splice_error(pool, leg, errno, now_ms)) return RAW_WRITE_ERR;
            } else {
                size_t len = room < RAW_SPLICE_CHUNK ? room : RAW_SPLICE_CHUNK;
                ssize_t n = transfer_pipe(src, p->fd[1], len);
                if (n > 0) {
                    leg->pipe_n = (unsigned)n;
                    continue;
                }
                /* TCP splice can stop at an urgent mark even when recv can
                 * advance. Check the socket before reporting EOF or waiting. */
                if (n < 0 && !again(errno) && !copy_on_splice_error(pool, leg, errno, now_ms))
                    return RAW_READ_ERR;
            }
        }

        /* Once bytes have left the source, neither a failed splice to the
         * destination nor pressure on the pool may lose them. Drain the pipe
         * first and keep only a partial send's tail in userspace. */
        int from_pipe = leg->pipe_n != 0;
        size_t len = room < RAW_COPY_CHUNK ? room : RAW_COPY_CHUNK;
        ssize_t n = read_copy(leg, p, src, buf, len);
        int read_error = n < 0 ? errno : 0;
        if (!leg->pipe_n && p) pipe_put(pool, leg);
        if (n <= 0) {
            if (from_pipe) return RAW_LOCAL_ERR;
            if (!n) return RAW_EOF;
            return again(read_error) ? RAW_WAIT : RAW_READ_ERR;
        }
        ssize_t w = write_socket(dst, buf, (size_t)n);
        if (w == n) {
            moved->total += (size_t)w;
            continue;
        }
        if (w < 0 && !again(errno)) return RAW_WRITE_ERR;
        if (w < 0) w = 0;
        moved->total += (size_t)w;
        leg->tail_n = (uint16_t)(n - w);
        leg->tail = malloc(leg->tail_n);
        if (!leg->tail) {
            leg->tail_n = 0;
            return RAW_LOCAL_ERR;
        }
        memcpy(leg->tail, buf + w, leg->tail_n);
        return RAW_WAIT;
    }
    return RAW_WAIT;
}

enum raw_result raw_pump(struct raw_pool *pool, struct raw_leg *leg, int src, int dst,
                         int temporary_fd, uint64_t now_ms, size_t budget,
                         unsigned char scratch[RAW_COPY_CHUNK], struct raw_moved *moved) {
    *moved = (struct raw_moved){0};
    int can_splice = splice_can_run(pool, leg, now_ms);
    if (!leg->pipe && can_splice) leg->pipe = pipe_take(pool, now_ms);
    int restore = -1;
    if (temporary_fd >= 0 && leg->pipe && can_splice) {
        int flags = get_status(temporary_fd);
        if (flags < 0) leg->copy_only = 1;
        else if (!(flags & O_NONBLOCK)) {
            if (set_status(temporary_fd, flags | O_NONBLOCK) < 0) leg->copy_only = 1;
            else restore = flags;
        }
    }
    enum raw_result rc = relay_bytes(pool, leg, src, dst, now_ms, budget, scratch, moved);
    if (!leg->pipe_n) pipe_put(pool, leg);
    if (restore >= 0 && set_status(temporary_fd, restore) < 0) return RAW_LOCAL_ERR;
    return rc;
}
