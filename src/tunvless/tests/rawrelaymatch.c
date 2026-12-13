#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

#include "rawrelay.h"
#include "unit.h"

static int fault_dst = -1, fault_errno, fault_hits, short_output;
static int stalled_src = -1, stalled_errno;
static int short_copy;
static uint64_t test_ms = 1000;

ssize_t __real_splice(int from, off_t *in, int to, off_t *out, size_t n, unsigned flags);
ssize_t __wrap_splice(int from, off_t *in, int to, off_t *out, size_t n, unsigned flags) {
    if (from == stalled_src) {
        stalled_src = -1;
        if (!stalled_errno) return 0;
        errno = stalled_errno;
        return -1;
    }
    if (to == fault_dst && fault_errno) {
        fault_hits++;
        errno = fault_errno;
        return -1;
    }
    if (to == fault_dst && short_output && n > 17) {
        n = 17;
        short_output = 0;
    }
    return __real_splice(from, in, to, out, n, flags);
}

ssize_t __real_send(int fd, const void *buf, size_t n, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags) {
    if (fd == fault_dst && short_copy && n > 17) {
        n = 17;
        short_copy = 0;
    }
    return __real_send(fd, buf, n, flags);
}

static void ensure(int ok, const char *why) {
    if (ok) return;
    perror(why);
    exit(2);
}

static void tcp_pair(int fd[2]) {
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof addr;
    ensure(listener >= 0, "socket listener");
    ensure(bind(listener, (const struct sockaddr *)&addr, len) == 0, "bind");
    ensure(listen(listener, 1) == 0 && getsockname(listener, (struct sockaddr *)&addr, &len) == 0, "listen");
    fd[0] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ensure(fd[0] >= 0 && connect(fd[0], (const struct sockaddr *)&addr, len) == 0, "connect");
    fd[1] = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    ensure(fd[1] >= 0, "accept");
    close(listener);
}

struct sample {
    int src[2], dst[2];
    struct raw_leg leg;
};

static unsigned char scratch[RAW_COPY_CHUNK];
static const unsigned char message[] = "first chunk and last chunk must leave in the exact same order";

static void sample_open(struct sample *s) {
    s->leg = (struct raw_leg){0};
    tcp_pair(s->src);
    tcp_pair(s->dst);
    ensure(send(s->src[0], message, sizeof message, MSG_NOSIGNAL) == (ssize_t)sizeof message, "send sample");
    ensure(shutdown(s->src[0], SHUT_WR) == 0, "source FIN");
    struct pollfd read = { .fd = s->src[1], .events = POLLIN };
    ensure(poll(&read, 1, 2000) == 1, "source readable");
}

static void sample_close(struct raw_pool *pool, struct sample *s) {
    raw_leg_close(pool, &s->leg);
    for (unsigned i = 0; i < 2; i++) {
        close(s->src[i]);
        close(s->dst[i]);
    }
}

static enum raw_result pump(struct raw_pool *pool, struct sample *s, int temp, struct raw_moved *m) {
    return raw_pump(pool, &s->leg, s->src[1], s->dst[1], temp, test_ms, 192 * 1024, scratch, m);
}

static void expect_end(struct raw_pool *pool, struct sample *s, const char *what,
                       size_t pushed, size_t spliced) {
    size_t through_pipe = 0;
    enum raw_result rc = RAW_WAIT;
    for (unsigned i = 0; i < 10; i++) {
        struct raw_moved m;
        rc = pump(pool, s, -1, &m);
        pushed += m.total;
        through_pipe += m.spliced;
        if (rc != RAW_WAIT) break;
        struct pollfd wait = raw_pending(&s->leg) ? (struct pollfd){s->dst[1], POLLOUT, 0}
                                                  : (struct pollfd){s->src[1], POLLIN, 0};
        if (poll(&wait, 1, 1000) <= 0) break;
    }
    check(what, RAW_EOF, rc);
    check("payload count", sizeof message, pushed);
    check("byte count that left via splice", (long)spliced, through_pipe);
    check("finished pipe and userspace tail were returned", 0, raw_pending(&s->leg) || s->leg.pipe);
    unsigned char got[sizeof message] = {0};
    ensure(shutdown(s->dst[1], SHUT_WR) == 0, "forwarded FIN");
    check("receiver gets all original bytes", sizeof got, recv(s->dst[0], got, sizeof got, MSG_WAITALL));
    check_mem("payload contents before FIN", message, got, sizeof got);
    check("receiver gets clean EOF", 0, recv(s->dst[0], got, sizeof got, 0));
}

static void test_pipe_pressure(void) {
    struct raw_pool pool = { .limit = 1 };
    struct sample a, b;
    struct raw_moved m;
    sample_open(&a);
    fault_dst = a.dst[1];
    fault_errno = EAGAIN;
    int flags = fcntl(a.src[1], F_GETFL);
    ensure(flags >= 0 && fcntl(a.src[1], F_SETFL, flags & ~O_NONBLOCK) == 0, "blocking socket fixture");
    check("blocked destination leaves work waiting", RAW_WAIT, pump(&pool, &a, a.src[1], &m));
    check("temporary nonblocking source is restored", flags & ~O_NONBLOCK, fcntl(a.src[1], F_GETFL));
    check("source data waits in its pipe", 1, a.leg.pipe_n > 0);
    check("blocked bytes are not counted as sent", 0, m.total);
    check("pipe is lazy and both FDs are close-on-exec", 1,
          pool.pipes[0].open && (fcntl(pool.pipes[0].fd[0], F_GETFD) & FD_CLOEXEC) &&
          (fcntl(pool.pipes[0].fd[1], F_GETFD) & FD_CLOEXEC));
    sample_open(&b);
    expect_end(&pool, &b, "a second flow copies while the only pipe is busy", 0, 0);
    sample_close(&pool, &b);
    fault_errno = 0;
    short_output = 1;
    ensure(raw_fd_nonblock(a.src[1]) == 0, "nonblocking socket fixture");
    expect_end(&pool, &a, "the partial splice drains before EOF", 0, sizeof message);
    check("a short positive splice was forced", 0, short_output);
    sample_close(&pool, &a);
    raw_pool_close(&pool);
}

static void test_unsupported_output(int err, unsigned pool_limit) {
    struct raw_pool pool = { .limit = 1 };
    struct sample s;
    sample_open(&s);
    fault_dst = s.dst[1];
    fault_errno = err;
    fault_hits = 0;
    expect_end(&pool, &s, "unsupported pipe output drains through the copy path", 0, 0);
    check("fault was reached after input splice", 1, fault_hits);
    check("unsupported direction stops retrying its splice", 1, s.leg.copy_only);
    check("global syscall rejection disables just this loop's pool", pool_limit, pool.limit);
    fault_errno = 0;
    sample_close(&pool, &s);
    raw_pool_close(&pool);
}

static void test_dirty_pipe_close(void) {
    struct raw_pool pool = { .limit = 1 };
    struct sample s;
    struct raw_moved m;
    sample_open(&s);
    fault_dst = s.dst[1];
    fault_errno = EAGAIN;
    check("aborted flow has undelivered pipe data", RAW_WAIT, pump(&pool, &s, -1, &m));
    int pipe_fd = pool.pipes[0].fd[0];
    sample_close(&pool, &s);
    check("abort closes the dirty pipe", 1, fcntl(pipe_fd, F_GETFD) == -1 && errno == EBADF);
    fault_errno = 0;
    sample_open(&s);
    expect_end(&pool, &s, "the next flow gets a new empty pipe", 0, sizeof message);
    sample_close(&pool, &s);
    raw_pool_close(&pool);
}

static void test_memory_pressure(void) {
    struct raw_pool pool = { .limit = 1 };
    struct sample a, b;
    struct raw_moved m;
    sample_open(&a);
    fault_dst = a.dst[1];
    fault_errno = ENOMEM;
    short_copy = 1;
    check("splice memory pressure switches to a partial copied write", RAW_WAIT, pump(&pool, &a, -1, &m));
    check("copied tail is queued after a partial send", 1, a.leg.tail_n > 0);
    check("only written fallback bytes are counted", 17, m.total);
    expect_end(&pool, &a, "the copied tail precedes EOF", m.total, 0);
    check("memory pressure pauses splice without disabling the leg", 1,
          !a.leg.copy_only && pool.copy_until_ms > test_ms);
    sample_close(&pool, &a);
    fault_errno = 0;
    sample_open(&b);
    test_ms = pool.copy_until_ms;
    expect_end(&pool, &b, "the pool retries splice after memory pressure", 0, sizeof message);
    sample_close(&pool, &b);
    raw_pool_close(&pool);
}

static void test_source_reset(void) {
    struct raw_pool pool = { .limit = 1 };
    struct sample s = {0};
    tcp_pair(s.src);
    tcp_pair(s.dst);
    struct linger linger = { .l_onoff = 1 };
    ensure(setsockopt(s.src[0], SOL_SOCKET, SO_LINGER, &linger, sizeof linger) == 0, "abortive linger");
    close(s.src[0]);
    s.src[0] = -1;
    struct pollfd wait = { .fd = s.src[1], .events = POLLIN };
    ensure(poll(&wait, 1, 2000) == 1 && (wait.revents & POLLERR), "source reset");
    struct raw_moved m;
    check("a source reset must not be forwarded as a FIN", RAW_READ_ERR, pump(&pool, &s, -1, &m));
    check("a reset counts no bytes as relayed", 0, m.total);
    sample_close(&pool, &s);
    raw_pool_close(&pool);
}

static void test_source_no_progress(int err) {
    struct raw_pool pool = { .limit = 1 };
    struct sample s;
    sample_open(&s);
    stalled_src = s.src[1];
    stalled_errno = err;
    expect_end(&pool, &s, "source splice without progress still delivers data readable by recv", 0, 0);
    check("a single source fallback leaves splice available", 0, s.leg.copy_only);
    sample_close(&pool, &s);
    raw_pool_close(&pool);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    alarm(15);
    test_pipe_pressure();
    test_unsupported_output(EINVAL, 1);
    test_unsupported_output(ENOSYS, 0);
    test_dirty_pipe_close();
    test_memory_pressure();
    test_source_no_progress(0);
    test_source_no_progress(EAGAIN);
    test_source_reset();
    return unit_done("rawrelaymatch");
}
