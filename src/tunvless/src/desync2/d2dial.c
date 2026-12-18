#include "desync2/d2dial.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

#include "desync2/d2.h"
#include "desync2/d2engine.h"
#include "desync2/d2flight.h"

/*
 * Relay backpressure tail.  The stack send contract is all-or-nothing per
 * call: SEND_OK means every byte is owned/ackable, SEND_AGAIN means none of
 * this call was written.  Any nonblocking send that hits EAGAIN (with or
 * without partial progress) is therefore held in this bounded per-session
 * tail (allocated lazily on the first EAGAIN) and flushed through due() with
 * next_ms=0; the whole-write fast path stays zero-copy and allocates nothing.
 * Stack send calls are bounded by up_write/TUNNEL_BUF (<=16.4 KiB), well below
 * this cap; any out-of-contract larger relay call is refused before writing
 * bytes.  When an append still cannot fit, remember the refused stack-sized
 * call so due() can hand the stack one writable wakeup (next_ms=0) after the
 * pending tail drains; the stack may be holding those refused bytes in its
 * early buffer and only retries them from a loop wakeup.
 */
#define D2D_RELAY_TAIL_MAX ((size_t)64u * 1024u)
#define D2D_UP_WRITE_MAX ((size_t)16u * 1024u)

enum d2d_phase {
    D2D_IDLE = 0,
    D2D_OPENED,
    D2D_LINKED,
    D2D_ACTIVE,
    D2D_CLEAN_DRAIN,
    D2D_RELAY,
    D2D_DEAD
};

/*
 * The stack keeps one session per connection slot and names sess_size in the
 * dialer table.  Only control state lives here; attempt data/plans come from
 * the bounded pool and are released on every terminal path.
 */
struct d2d_sess {
    int fd;
    const d2dial_ctx_t *ctx;
    d2_attempt_t *att;
    const uint8_t *drain;   /* clean-result owned bytes (borrowed from att) */
    uint8_t *tail;          /* lazily allocated relay backpressure tail */
    uint32_t drain_len;     /* bounded by D2_FLIGHT_MAX */
    uint32_t drain_off;
    uint32_t tail_len;      /* bounded by D2D_RELAY_TAIL_MAX */
    uint32_t tail_off;
    d2_lease_ledger_t *raw_lease_owner; /* compact raw lease handoff token */
    uint32_t raw_lease_bytes;
    uint32_t raw_lease_id;
    uint16_t port;
    uint8_t addr[16];
    uint8_t v6;
    uint8_t phase;
    uint8_t fin_want;
    uint8_t shutdown_done;
    uint8_t relay_blocked;
    uint8_t raw_lease_active;
};

_Static_assert(sizeof(struct d2d_sess) <= 128, "D2 dialer session must stay small");

static uint64_t d2d_now_ms(const d2dial_ctx_t *c) {
    if (c != NULL && c->now_ms != NULL) { return c->now_ms(); }
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { return 0; }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static const d2_io_ops_t *d2d_io(const d2dial_ctx_t *c) {
    return (c != NULL && c->io != NULL) ? c->io : &d2_io_sys;
}

/* dialer_ops callbacks pass ctx as const void *; the context object itself is
 * mutable caller storage (owns the pool lock). */
static pthread_mutex_t *d2d_lock_of(const d2dial_ctx_t *c) {
    return (pthread_mutex_t *)&c->lock;
}

int d2dial_ctx_init(d2dial_ctx_t *c, d2_pool_t *pool, const firc_d2_ir_t *ir,
                    const d2_io_ops_t *io, int (*prepare_sock)(int fd),
                    uint64_t (*now_ms)(void)) {
    if (c == NULL || pool == NULL || ir == NULL) { return -1; }
    memset(c, 0, sizeof *c);
    c->pool = pool;
    c->ir = ir;
    c->io = io != NULL ? io : &d2_io_sys;
    c->prepare_sock = prepare_sock;
    c->now_ms = now_ms;
    c->raw_ops = &d2_raw_ops_sys;
    c->raw_rng = NULL;
    c->raw_rng_ud = NULL;
    d2_lease_ledger_init(&c->raw_ledger);
    if (pthread_mutex_init(d2d_lock_of(c), NULL) != 0) {
        memset(c, 0, sizeof *c);
        return -1;
    }
    c->lock_inited = 1;
    return 0;
}

void d2dial_ctx_destroy(d2dial_ctx_t *c) {
    if (c == NULL) { return; }
    if (c->lock_inited) {
        (void)pthread_mutex_destroy(d2d_lock_of(c));
        c->lock_inited = 0;
    }
    memset(c, 0, sizeof *c);
}

static void d2d_reset_fields(struct d2d_sess *s) {
    s->fd = -1;
    s->ctx = NULL;
    s->att = NULL;
    s->drain = NULL;
    s->drain_len = 0;
    s->drain_off = 0;
    s->tail = NULL;
    s->tail_len = 0;
    s->tail_off = 0;
    s->raw_lease_owner = NULL;
    s->raw_lease_bytes = 0;
    s->raw_lease_id = 0;
    s->raw_lease_active = 0;
    s->port = 0;
    s->v6 = 0;
    s->phase = (uint8_t)D2D_IDLE;
    s->fin_want = 0;
    s->shutdown_done = 0;
    s->relay_blocked = 0;
}

static int d2d_do_shutdown(struct d2d_sess *s) {
    if (s->fd < 0) { return -1; }
    const d2_io_ops_t *io = d2d_io(s->ctx);
    if (io == NULL || io->shutdown == NULL) { return -1; }
    for (;;) {
        int rc = io->shutdown(s->fd, SHUT_WR);
        if (rc == 0) { return 0; }
        if (errno == EINTR) { continue; }
        return -1;
    }
}

/* Release the session's handed-off raw lease token exactly once.  Callers
 * must have closed the TCP fd first (d2d_close_fd_only enforces that order). */
static void d2d_release_raw_lease(struct d2d_sess *s) {
    if (!s->raw_lease_active) { return; }
    d2_raw_lease_t tok;
    memset(&tok, 0, sizeof tok);
    tok.owner = s->raw_lease_owner;
    tok.bytes = (size_t)s->raw_lease_bytes;
    tok.id = s->raw_lease_id;
    tok.active = true;
    d2_lease_ledger_t *owner = s->raw_lease_owner;
    s->raw_lease_owner = NULL;
    s->raw_lease_bytes = 0;
    s->raw_lease_id = 0;
    s->raw_lease_active = 0;
    if (owner != NULL) { (void)d2_raw_lease_release(owner, &tok); }
}

static void d2d_close_fd_only(struct d2d_sess *s) {
    if (s->fd >= 0) {
        const d2_io_ops_t *io = d2d_io(s->ctx);
        if (io != NULL && io->close != NULL) {
            (void)io->close(s->fd);
        } else {
            (void)close(s->fd);
        }
        s->fd = -1;
    }
    /* Raw lease is released strictly after the TCP fd close (or when the
     * engine already closed it abortively and released its own lease). */
    d2d_release_raw_lease(s);
}

static void d2d_tail_free(struct d2d_sess *s) {
    if (s->tail != NULL) {
        free(s->tail);
        s->tail = NULL;
    }
    s->tail_len = 0;
    s->tail_off = 0;
}

/* Flush relay tail: 1 drained/free, 0 pending (EAGAIN/EINTR/E0), -1 error. */
static int d2d_tail_flush(struct d2d_sess *s) {
    if (s->tail == NULL) { return 1; }
    const d2_io_ops_t *io = d2d_io(s->ctx);
    if (io == NULL || io->send == NULL || s->fd < 0) { return -1; }
    while (s->tail_off < s->tail_len) {
        size_t left = s->tail_len - s->tail_off;
        ssize_t w = io->send(s->fd, s->tail + s->tail_off, left, 0);
        if (w > 0) {
            if ((size_t)w > left) { return -1; }
            s->tail_off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) { continue; }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { return 0; }
        if (w == 0) { return 0; }
        return -1;
    }
    d2d_tail_free(s);
    return 1;
}

/* Append new bytes after any pending tail; 0 ok (accepted all n), -1 full/alloc fail. */
static int d2d_tail_append(struct d2d_sess *s, const uint8_t *d, size_t n) {
    if (n == 0) { return 0; }
    if (n > D2D_RELAY_TAIL_MAX) { return -1; }
    if (s->tail != NULL && s->tail_off > 0) {
        uint32_t rem = s->tail_len - s->tail_off;
        if (rem > 0) { memmove(s->tail, s->tail + s->tail_off, (size_t)rem); }
        s->tail_len = rem;
        s->tail_off = 0;
        if (rem == 0) { d2d_tail_free(s); }
    }
    if (s->tail == NULL) {
        s->tail = malloc(D2D_RELAY_TAIL_MAX);
        if (s->tail == NULL) { return -1; }
        s->tail_len = 0;
        s->tail_off = 0;
    }
    if (n > D2D_RELAY_TAIL_MAX - (size_t)s->tail_len) { return -1; }
    memcpy(s->tail + s->tail_len, d, n);
    s->tail_len += (uint32_t)n;
    return 0;
}

static void d2d_relay_dead(struct d2d_sess *s) {
    d2d_tail_free(s);
    d2d_close_fd_only(s);
    s->phase = (uint8_t)D2D_DEAD;
}

/* Direct relay write preserving the stack all-or-nothing SEND_* contract. */
static int d2d_relay_send(struct d2d_sess *s, const uint8_t *d, size_t n) {
    if (n == 0) { return SEND_OK; }
    if (d == NULL) { return SEND_FATAL; }
    const d2_io_ops_t *io = d2d_io(s->ctx);
    if (io == NULL || io->send == NULL || s->fd < 0) { return SEND_FATAL; }
    if (s->tail != NULL) {
        int fr = d2d_tail_flush(s);
        if (fr < 0) { return SEND_FATAL; }
        if (s->tail != NULL) {
            if (d2d_tail_append(s, d, n) != 0) {
                if (n <= D2D_UP_WRITE_MAX) { s->relay_blocked = 1; }
                return SEND_AGAIN;
            }
            s->relay_blocked = 0;
            return SEND_OK;
        }
    }
    if (n > D2D_RELAY_TAIL_MAX) { return SEND_FATAL; }
    size_t off = 0;
    while (off < n) {
        size_t left = n - off;
        ssize_t w = io->send(s->fd, d + off, left, 0);
        if (w > 0) {
            if ((size_t)w > left) { return SEND_FATAL; }
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) { continue; }
        if (w == 0 || (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            if (d2d_tail_append(s, d + off, n - off) != 0) { return SEND_FATAL; }
            s->relay_blocked = 0;
            return SEND_OK;
        }
        return SEND_FATAL;
    }
    s->relay_blocked = 0;
    return SEND_OK;
}

/* Release engine attempt block/owned data; never closes a fd returned by the engine. */
static void d2d_engine_release_locked(struct d2d_sess *s) {
    if (s->att == NULL) { return; }
    const d2dial_ctx_t *c = s->ctx;
    /* APPLIED + unconfirmed SO_SNDBUF restore: take the lease token before
     * closing the attempt (engine refuses close while the token is untaken). */
    d2_raw_lease_t tok;
    if (d2_attempt_take_raw_lease(s->att, &tok)) {
        s->raw_lease_owner = tok.owner;
        s->raw_lease_bytes = (uint32_t)tok.bytes;
        s->raw_lease_id = tok.id;
        s->raw_lease_active = 1;
    }
    (void)d2_attempt_close(s->att, d2d_now_ms(c));
    if (d2_attempt_fd(s->att) < 0) { s->fd = -1; }
    if (c != NULL && c->pool != NULL) { (void)d2_pool_release(c->pool, s->att); }
    s->att = NULL;
    s->drain = NULL;
    s->drain_len = 0;
    s->drain_off = 0;
}

static void d2d_clean_fail_locked(struct d2d_sess *s) {
    if (s->att != NULL) {
        /* Clean result: engine fd_active is false, so it does not close the fd. */
        d2d_engine_release_locked(s);
    }
    s->drain = NULL;
    s->drain_len = 0;
    s->drain_off = 0;
    d2d_tail_free(s);
    d2d_close_fd_only(s);
    s->phase = (uint8_t)D2D_DEAD;
}

/* Clean result with n>0 but new bytes not accepted (allocation/quota failure or
 * a clean termination that did not hold the presented bytes): manual adapter
 * must refuse the flow, never enter passthrough on retry. */
static void d2d_refuse_clean_locked(struct d2d_sess *s) {
    if (s->att != NULL) {
        (void)d2_attempt_owned_bytes_release(s->att);
        d2d_engine_release_locked(s);
    }
    s->drain = NULL;
    s->drain_len = 0;
    s->drain_off = 0;
    d2d_tail_free(s);
    d2d_close_fd_only(s);
    s->phase = (uint8_t)D2D_DEAD;
}

static int d2d_finish_clean_locked(struct d2d_sess *s) {
    if (s->att != NULL) {
        (void)d2_attempt_owned_bytes_release(s->att);
        d2d_engine_release_locked(s);
    }
    s->drain = NULL;
    s->drain_len = 0;
    s->drain_off = 0;
    d2d_tail_free(s);
    s->phase = (uint8_t)D2D_RELAY;
    if (s->fin_want && !s->shutdown_done) {
        if (d2d_do_shutdown(s) != 0) {
            d2d_close_fd_only(s);
            s->phase = (uint8_t)D2D_DEAD;
            return -1;
        }
        s->shutdown_done = 1;
    }
    return 0;
}

/* Flush clean-result owned bytes in original order; 1 done, 0 pending EAGAIN, -1 error. */
static int d2d_flush_clean_locked(struct d2d_sess *s) {
    if (s->phase == (uint8_t)D2D_DEAD) { return -1; }
    if (s->phase != (uint8_t)D2D_CLEAN_DRAIN) { return 1; }
    const d2dial_ctx_t *c = s->ctx;
    const d2_io_ops_t *io = d2d_io(c);
    if (io == NULL || io->send == NULL || s->fd < 0) {
        d2d_clean_fail_locked(s);
        return -1;
    }
    while (s->drain_off < s->drain_len) {
        size_t left = s->drain_len - s->drain_off;
        ssize_t w = io->send(s->fd, s->drain + s->drain_off, left, 0);
        if (w > 0) {
            if ((size_t)w > left) {
                d2d_clean_fail_locked(s);
                return -1;
            }
            s->drain_off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) { continue; }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { return 0; }
        if (w == 0) { return 0; }
        d2d_clean_fail_locked(s);
        return -1;
    }
    if (d2d_finish_clean_locked(s) != 0) { return -1; }
    return 1;
}

static void d2d_settle_clean_locked(struct d2d_sess *s) {
    if (s->att == NULL) {
        s->phase = (uint8_t)D2D_DEAD;
        return;
    }
    enum d2_attempt_result res = D2_RESULT_NONE;
    (void)d2_attempt_result(s->att, &res);
    size_t len = 0;
    const uint8_t *owned = d2_attempt_owned_bytes(s->att, &len);
    if (len > 0 && owned != NULL) {
        s->drain = owned;
        s->drain_len = (uint32_t)len;
        s->drain_off = 0;
        s->phase = (uint8_t)D2D_CLEAN_DRAIN;
        (void)d2d_flush_clean_locked(s);
        return;
    }
    s->drain = NULL;
    s->drain_len = 0;
    s->drain_off = 0;
    s->phase = (uint8_t)D2D_CLEAN_DRAIN;
    (void)d2d_finish_clean_locked(s);
}

static int d2d_settle_applied_locked(struct d2d_sess *s) {
    if (s->att == NULL) {
        s->phase = (uint8_t)D2D_DEAD;
        return -1;
    }
    enum d2_attempt_result res = D2_RESULT_NONE;
    (void)d2_attempt_result(s->att, &res);
    d2d_engine_release_locked(s);
    d2d_tail_free(s);
    s->phase = (uint8_t)D2D_RELAY;
    if (s->fin_want && !s->shutdown_done) {
        if (d2d_do_shutdown(s) != 0) {
            d2d_close_fd_only(s);
            s->phase = (uint8_t)D2D_DEAD;
            return -1;
        }
        s->shutdown_done = 1;
    }
    return 0;
}

static void d2d_settle_abort_locked(struct d2d_sess *s) {
    if (s->att == NULL) {
        s->phase = (uint8_t)D2D_DEAD;
        return;
    }
    enum d2_attempt_result res = D2_RESULT_NONE;
    (void)d2_attempt_result(s->att, &res);
    /* Engine closed the fd abortively (att->fd == -1); do not close it twice. */
    d2d_engine_release_locked(s);
    d2d_tail_free(s);
    s->phase = (uint8_t)D2D_DEAD;
}

static void d2d_kill_attempt_locked(struct d2d_sess *s) {
    if (s->att != NULL) {
        /* Result NONE: d2_attempt_close cancels; committed phase closes via RST. */
        d2d_engine_release_locked(s);
    }
    d2d_tail_free(s);
    s->phase = (uint8_t)D2D_DEAD;
}

static int d2d_make_attempt_locked(struct d2d_sess *s) {
    const d2dial_ctx_t *c = s->ctx;
    if (c == NULL || c->pool == NULL || c->ir == NULL || s->fd < 0) { return -1; }
    void *mem = d2_pool_alloc(c->pool, sizeof(d2_attempt_t));
    if (mem == NULL) { return -1; }
    d2_attempt_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.fd = s->fd;
    cfg.io = d2d_io(c);
    cfg.pool = c->pool;
    cfg.ir = c->ir;
    cfg.dport = s->port;
    cfg.ipv6 = s->v6 != 0;
    cfg.raw_ops = c->raw_ops != NULL ? c->raw_ops : &d2_raw_ops_sys;
    cfg.raw_ledger = (d2_lease_ledger_t *)&c->raw_ledger;
    cfg.rng = c->raw_rng;
    cfg.rng_ud = c->raw_rng_ud;
    if (d2_attempt_open((d2_attempt_t *)mem, &cfg) != D2_OK) {
        (void)d2_pool_release(c->pool, mem);
        return -1;
    }
    s->att = (d2_attempt_t *)mem;
    s->phase = (uint8_t)D2D_ACTIVE;
    return 0;
}

static const char *d2d_peer(const void *ctx) {
    (void)ctx;
    return "direct";
}

static void d2d_describe(const void *ctx, char *out, size_t n) {
    (void)ctx;
    if (out != NULL && n > 0) { snprintf(out, n, "desync2"); }
}

static const char *d2d_strerror(int rc) {
    return rc ? strerror(rc > 0 ? rc : -rc) : "ok";
}

static void d2d_connect_failed(const void *ctx, void *sess, int cfd, int rc) {
    (void)ctx;
    (void)sess;
    (void)cfd;
    (void)rc;
}

static void d2d_take(void *dst, void *src) {
    /* No spare sessions exist for D2 (no DC_PRECONNECT); keep a defensive fd move. */
    struct d2d_sess *d = dst;
    struct d2d_sess *s = src;
    if (d == NULL || s == NULL || s->att != NULL || s->raw_lease_active) { return; }
    d->fd = s->fd;
    if (d->ctx == NULL) { d->ctx = s->ctx; }
    s->fd = -1;
}

static void d2d_clear(void *sess) {
    struct d2d_sess *s = sess;
    if (s == NULL) { return; }
    d2d_reset_fields(s);
}

static int d2d_fd(const void *sess) {
    const struct d2d_sess *s = sess;
    return s != NULL ? s->fd : -1;
}

static int d2d_has_data(const void *sess) {
    (void)sess;
    return 0;
}

static int d2d_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp, int quic) {
    struct d2d_sess *s = sess;
    const d2dial_ctx_t *c = ctx;
    if (s == NULL) { return -1; }
    /* Refuse UDP/QUIC before touching the session, socket or payload. */
    if (udp || quic) { return -1; }
    if (c == NULL || k == NULL || c->pool == NULL || c->ir == NULL) { return -1; }
    if (k->proto != (uint8_t)IPPROTO_TCP) { return -1; }
    if (s->att != NULL || s->raw_lease_active) { return -1; }
    d2d_reset_fields(s);
    s->ctx = c;
    s->port = k->dport;
    s->v6 = (uint8_t)(k->v6 != 0);
    memset(s->addr, 0, sizeof s->addr);
    memcpy(s->addr, k->dst.b, s->v6 ? 16u : 4u);
    s->phase = (uint8_t)D2D_OPENED;
    return 0;
}

static int d2d_connect(const void *ctx, void *sess, int timeout_s) {
    struct d2d_sess *s = sess;
    const d2dial_ctx_t *c = ctx;
    if (s == NULL || c == NULL) { return EINVAL; }
    if (s->phase != (uint8_t)D2D_OPENED || s->fd >= 0 || s->att != NULL) { return EALREADY; }
    if (c->prepare_sock == NULL) { return EPERM; }
    if (timeout_s <= 0) { timeout_s = 1; }
    int fam = s->v6 ? AF_INET6 : AF_INET;
    int fd = socket(fam, SOCK_STREAM, 0);
    if (fd < 0) { return errno != 0 ? errno : EIO; }
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl >= 0) { (void)fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC); }
    if (c->prepare_sock(fd) != 0) {
        (void)close(fd);
        return EPERM;
    }
    struct timeval tv;
    tv.tv_sec = timeout_s;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof one);
    int rc;
    if (s->v6) {
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(s->port);
        memcpy(&a.sin6_addr, s->addr, 16u);
        rc = connect(fd, (struct sockaddr *)&a, (socklen_t)sizeof a);
    } else {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(s->port);
        memcpy(&a.sin_addr, s->addr, 4u);
        rc = connect(fd, (struct sockaddr *)&a, (socklen_t)sizeof a);
    }
    if (rc != 0) {
        int err = errno != 0 ? errno : ETIMEDOUT;
        if (err == EINPROGRESS || err == EAGAIN) { err = ETIMEDOUT; }
        (void)close(fd);
        return err;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
        int err = errno != 0 ? errno : EIO;
        (void)close(fd);
        return err;
    }
    s->ctx = c;
    s->fd = fd;
    s->phase = (uint8_t)D2D_LINKED;
    return 0;
}

static void d2d_close(void *sess) {
    struct d2d_sess *s = sess;
    if (s == NULL) { return; }
    const d2dial_ctx_t *c = s->ctx;
    if (s->att != NULL && c != NULL) {
        (void)pthread_mutex_lock(d2d_lock_of(c));
        /* close() cancels an active attempt (abortive after commit), takes any
         * handed-off raw lease token, and releases owned bytes/plan/data once. */
        d2d_engine_release_locked(s);
        (void)pthread_mutex_unlock(d2d_lock_of(c));
    } else if (s->att != NULL) {
        s->att = NULL;
    }
    d2d_tail_free(s);
    if (s->fd >= 0 && (c != NULL || s->phase != (uint8_t)D2D_IDLE)) {
        d2d_close_fd_only(s);
    } else if (s->raw_lease_active) {
        d2d_release_raw_lease(s);
    }
    d2d_reset_fields(s);
}

static int d2d_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                    const unsigned char *d, size_t n) {
    (void)ctx;
    (void)k;
    struct d2d_sess *s = sess;
    if (s == NULL || s->ctx == NULL || udp) { return SEND_FATAL; }
    if (n > 0 && d == NULL) { return SEND_FATAL; }
    const d2dial_ctx_t *c = s->ctx;

    if (s->phase == (uint8_t)D2D_LINKED) {
        if (n == 0) {
            /* Server-first signal: enter clean direct passthrough immediately. */
            s->phase = (uint8_t)D2D_RELAY;
            return SEND_OK;
        }
        (void)pthread_mutex_lock(d2d_lock_of(c));
        if (d2d_make_attempt_locked(s) != 0) {
            (void)pthread_mutex_unlock(d2d_lock_of(c));
            d2d_tail_free(s);
            d2d_close_fd_only(s);
            s->phase = (uint8_t)D2D_DEAD;
            return SEND_FATAL;
        }
        size_t before = s->att->accepted_len;
        enum d2_send_result er = d2_attempt_send(s->att, d, n, d2d_now_ms(c));
        int out = SEND_FATAL;
        if (er == D2_SEND_OK) {
            out = SEND_OK;
        } else if (er == D2_SEND_AGAIN) {
            out = SEND_AGAIN;
        } else if (er == D2_SEND_INVAL) {
            d2d_kill_attempt_locked(s);
            out = SEND_FATAL;
        } else {
            enum d2_attempt_result r = d2_attempt_peek_result(s->att);
            if (r == D2_RESULT_NOT_APPLICABLE || r == D2_RESULT_LOCAL_ERROR_CLEAN) {
                size_t olen = 0;
                const uint8_t *owned = d2_attempt_owned_bytes(s->att, &olen);
                int accepted_new = (n == 0) ||
                                   (before <= SIZE_MAX - n && olen == before + n &&
                                    (n == 0 || owned != NULL));
                if (!accepted_new) {
                    d2d_refuse_clean_locked(s);
                    out = SEND_FATAL;
                } else {
                    d2d_settle_clean_locked(s);
                    out = s->phase == (uint8_t)D2D_DEAD ? SEND_FATAL : SEND_OK;
                }
            } else if (r == D2_RESULT_APPLIED) {
                out = d2d_settle_applied_locked(s) == 0 ? SEND_OK : SEND_FATAL;
            } else if (r == D2_RESULT_LOCAL_ABORT || r == D2_RESULT_TRANSPORT_FAILURE ||
                       r == D2_RESULT_CANCELLED) {
                d2d_settle_abort_locked(s);
                out = SEND_FATAL;
            } else {
                d2d_kill_attempt_locked(s);
                out = SEND_FATAL;
            }
        }
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        return out;
    }

    if (s->phase == (uint8_t)D2D_ACTIVE) {
        (void)pthread_mutex_lock(d2d_lock_of(c));
        if (s->att == NULL) {
            (void)pthread_mutex_unlock(d2d_lock_of(c));
            s->phase = (uint8_t)D2D_DEAD;
            return SEND_FATAL;
        }
        size_t before = s->att->accepted_len;
        enum d2_send_result er = d2_attempt_send(s->att, d, n, d2d_now_ms(c));
        int out = SEND_FATAL;
        if (er == D2_SEND_OK) {
            out = SEND_OK;
        } else if (er == D2_SEND_AGAIN) {
            out = SEND_AGAIN;
        } else if (er == D2_SEND_INVAL) {
            d2d_kill_attempt_locked(s);
            out = SEND_FATAL;
        } else {
            enum d2_attempt_result r = d2_attempt_peek_result(s->att);
            if (r == D2_RESULT_NOT_APPLICABLE || r == D2_RESULT_LOCAL_ERROR_CLEAN) {
                size_t olen = 0;
                const uint8_t *owned = d2_attempt_owned_bytes(s->att, &olen);
                int accepted_new = (n == 0) ||
                                   (before <= SIZE_MAX - n && olen == before + n &&
                                    (n == 0 || owned != NULL));
                if (!accepted_new) {
                    d2d_refuse_clean_locked(s);
                    out = SEND_FATAL;
                } else {
                    d2d_settle_clean_locked(s);
                    out = s->phase == (uint8_t)D2D_DEAD ? SEND_FATAL : SEND_OK;
                }
            } else if (r == D2_RESULT_APPLIED) {
                out = d2d_settle_applied_locked(s) == 0 ? SEND_OK : SEND_FATAL;
            } else if (r == D2_RESULT_LOCAL_ABORT || r == D2_RESULT_TRANSPORT_FAILURE ||
                       r == D2_RESULT_CANCELLED) {
                d2d_settle_abort_locked(s);
                out = SEND_FATAL;
            } else {
                d2d_kill_attempt_locked(s);
                out = SEND_FATAL;
            }
        }
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        return out;
    }

    if (s->phase == (uint8_t)D2D_CLEAN_DRAIN) {
        if (n == 0) { return SEND_OK; }
        (void)pthread_mutex_lock(d2d_lock_of(c));
        (void)d2d_flush_clean_locked(s);
        int st = s->phase;
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        if (st == (uint8_t)D2D_DEAD) { return SEND_FATAL; }
        if (st == (uint8_t)D2D_CLEAN_DRAIN) { return SEND_AGAIN; }
        int sr = d2d_relay_send(s, d, n);
        if (sr == SEND_FATAL) { d2d_relay_dead(s); }
        return sr;
    }

    if (s->phase == (uint8_t)D2D_RELAY) {
        if (n == 0) { return SEND_OK; }
        int sr = d2d_relay_send(s, d, n);
        if (sr == SEND_FATAL) { d2d_relay_dead(s); }
        return sr;
    }

    return SEND_FATAL;
}

static int d2d_due(void *sess, uint64_t now_ms, int *next_ms) {
    if (next_ms == NULL) { return SEND_FATAL; }
    *next_ms = -1;
    struct d2d_sess *s = sess;
    if (s == NULL || s->ctx == NULL) { return SEND_FATAL; }
    const d2dial_ctx_t *c = s->ctx;

    if (s->phase == (uint8_t)D2D_ACTIVE) {
        (void)pthread_mutex_lock(d2d_lock_of(c));
        if (s->att == NULL) {
            (void)pthread_mutex_unlock(d2d_lock_of(c));
            s->phase = (uint8_t)D2D_DEAD;
            *next_ms = -2;
            return SEND_FATAL;
        }
        int rc = d2_attempt_due(s->att, now_ms, next_ms);
        if (rc != D2_OK) {
            d2d_kill_attempt_locked(s);
            (void)pthread_mutex_unlock(d2d_lock_of(c));
            *next_ms = -2;
            return SEND_FATAL;
        }
        enum d2_attempt_result r = d2_attempt_peek_result(s->att);
        int out = SEND_OK;
        if (r == D2_RESULT_NOT_APPLICABLE || r == D2_RESULT_LOCAL_ERROR_CLEAN) {
            d2d_settle_clean_locked(s);
            if (s->phase == (uint8_t)D2D_DEAD) {
                out = SEND_FATAL;
                *next_ms = -1;
            } else if (s->phase == (uint8_t)D2D_CLEAN_DRAIN) {
                *next_ms = 0;
            } else {
                /* Relay idle: -1 (not -2) keeps the stack's no_due clear so a
                 * later partial relay write can arm EPOLLOUT through due(). */
                *next_ms = -1;
            }
        } else if (r == D2_RESULT_APPLIED) {
            if (d2d_settle_applied_locked(s) != 0) { out = SEND_FATAL; *next_ms = -1; }
            else { *next_ms = -1; }
        } else if (r == D2_RESULT_LOCAL_ABORT || r == D2_RESULT_TRANSPORT_FAILURE ||
                   r == D2_RESULT_CANCELLED) {
            d2d_settle_abort_locked(s);
            out = SEND_FATAL;
            *next_ms = -2;
        } else if (*next_ms < 0) {
            *next_ms = 0;
        }
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        return out;
    }

    if (s->phase == (uint8_t)D2D_CLEAN_DRAIN) {
        (void)pthread_mutex_lock(d2d_lock_of(c));
        int fr = d2d_flush_clean_locked(s);
        int st = s->phase;
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        if (fr < 0 || st == (uint8_t)D2D_DEAD) {
            *next_ms = -1;
            return SEND_FATAL;
        }
        if (st == (uint8_t)D2D_CLEAN_DRAIN) {
            *next_ms = 0;
            return SEND_OK;
        }
        *next_ms = -1;
        return SEND_OK;
    }

    if (s->phase == (uint8_t)D2D_RELAY) {
        if (s->tail != NULL) {
            int fr = d2d_tail_flush(s);
            if (fr < 0) {
                d2d_relay_dead(s);
                *next_ms = -1;
                return SEND_FATAL;
            }
            if (s->tail != NULL) {
                *next_ms = 0;
                return SEND_OK;
            }
        }
        if (s->fin_want && !s->shutdown_done) {
            if (d2d_do_shutdown(s) != 0) {
                d2d_relay_dead(s);
                *next_ms = -1;
                return SEND_FATAL;
            }
            s->shutdown_done = 1;
        }
        if (s->relay_blocked) {
            /* One-shot writable wakeup for bytes the stack held after SEND_AGAIN. */
            s->relay_blocked = 0;
            *next_ms = 0;
            return SEND_OK;
        }
        *next_ms = -1;
        return SEND_OK;
    }

    if (s->phase == (uint8_t)D2D_DEAD) {
        *next_ms = -1;
        return SEND_FATAL;
    }
    *next_ms = -1;
    return SEND_OK;
}

static int d2d_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data,
                    size_t *got) {
    if (got != NULL) { *got = 0; }
    if (data != NULL) { *data = buf; }
    struct d2d_sess *s = sess;
    if (s == NULL || s->ctx == NULL || data == NULL || got == NULL) { return -1; }
    const d2dial_ctx_t *c = s->ctx;

    if (s->phase == (uint8_t)D2D_ACTIVE) {
        (void)pthread_mutex_lock(d2d_lock_of(c));
        if (s->att != NULL) {
            enum d2_phase ep = d2_attempt_phase(s->att);
            if (ep != D2_PHASE_COMMITTED && ep != D2_PHASE_RELAY) {
                /* Server speaks before any strategy byte was committed: clean passthrough. */
                int fr = d2_attempt_finish(s->att, d2d_now_ms(c));
                enum d2_attempt_result r = d2_attempt_peek_result(s->att);
                if (r == D2_RESULT_NOT_APPLICABLE || r == D2_RESULT_LOCAL_ERROR_CLEAN) {
                    d2d_settle_clean_locked(s);
                } else if (r == D2_RESULT_APPLIED) {
                    (void)d2d_settle_applied_locked(s);
                } else if (r == D2_RESULT_LOCAL_ABORT ||
                           r == D2_RESULT_TRANSPORT_FAILURE ||
                           r == D2_RESULT_CANCELLED) {
                    d2d_settle_abort_locked(s);
                } else if (fr != D2_OK) {
                    d2d_kill_attempt_locked(s);
                }
            }
        }
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        if (s->phase == (uint8_t)D2D_DEAD) { return -1; }
    } else if (s->phase == (uint8_t)D2D_LINKED) {
        /* Server-first protocol: never hold the server's banner/response. */
        s->phase = (uint8_t)D2D_RELAY;
    }

    if (s->phase != (uint8_t)D2D_ACTIVE && s->phase != (uint8_t)D2D_CLEAN_DRAIN &&
        s->phase != (uint8_t)D2D_RELAY) {
        return -1;
    }
    if (cap == 0) { return 0; }
    if (s->fd < 0) { return -1; }
    const d2_io_ops_t *io = d2d_io(c);
    if (io == NULL || io->recv == NULL) { return -1; }
    for (;;) {
        ssize_t r = io->recv(s->fd, buf, cap, 0);
        if (r > 0) {
            *data = buf;
            *got = (size_t)r;
            return 0;
        }
        if (r == 0) { return READ_CLOSED; }
        if (errno == EINTR) { continue; }
        if (errno == EAGAIN || errno == EWOULDBLOCK) { return 0; }
        return -1;
    }
}

static int d2d_finish(const void *ctx, void *sess) {
    (void)ctx;
    struct d2d_sess *s = sess;
    if (s == NULL || s->ctx == NULL) { return SEND_FATAL; }
    const d2dial_ctx_t *c = s->ctx;

    if (s->phase == (uint8_t)D2D_LINKED) {
        s->phase = (uint8_t)D2D_RELAY;
        s->fin_want = 1;
        if (d2d_do_shutdown(s) != 0) {
            d2d_relay_dead(s);
            return SEND_FATAL;
        }
        s->shutdown_done = 1;
        return SEND_OK;
    }
    if (s->phase == (uint8_t)D2D_RELAY) {
        s->fin_want = 1;
        if (s->tail != NULL) {
            int fr = d2d_tail_flush(s);
            if (fr < 0) {
                d2d_relay_dead(s);
                return SEND_FATAL;
            }
            if (s->tail != NULL) {
                /* Accepted tail still pending: defer shutdown; due()/EPOLLOUT
                 * flushes it and performs SHUT_WR once drained. */
                return SEND_OK;
            }
        }
        if (s->shutdown_done) { return SEND_OK; }
        if (d2d_do_shutdown(s) != 0) {
            d2d_relay_dead(s);
            return SEND_FATAL;
        }
        s->shutdown_done = 1;
        return SEND_OK;
    }
    if (s->phase == (uint8_t)D2D_CLEAN_DRAIN) {
        (void)pthread_mutex_lock(d2d_lock_of(c));
        s->fin_want = 1;
        (void)d2d_flush_clean_locked(s);
        int dead = s->phase == (uint8_t)D2D_DEAD;
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        return dead ? SEND_FATAL : SEND_OK;
    }
    if (s->phase == (uint8_t)D2D_ACTIVE) {
        (void)pthread_mutex_lock(d2d_lock_of(c));
        if (s->att == NULL) {
            (void)pthread_mutex_unlock(d2d_lock_of(c));
            s->phase = (uint8_t)D2D_DEAD;
            return SEND_FATAL;
        }
        enum d2_phase ep = d2_attempt_phase(s->att);
        s->fin_want = 1;
        int fr = d2_attempt_finish(s->att, d2d_now_ms(c));
        enum d2_attempt_result r = d2_attempt_peek_result(s->att);
        int out = SEND_OK;
        if (r == D2_RESULT_NOT_APPLICABLE || r == D2_RESULT_LOCAL_ERROR_CLEAN) {
            d2d_settle_clean_locked(s);
            if (s->phase == (uint8_t)D2D_DEAD) { out = SEND_FATAL; }
        } else if (r == D2_RESULT_APPLIED) {
            if (d2d_settle_applied_locked(s) != 0) { out = SEND_FATAL; }
        } else if (r == D2_RESULT_LOCAL_ABORT || r == D2_RESULT_TRANSPORT_FAILURE ||
                   r == D2_RESULT_CANCELLED) {
            d2d_settle_abort_locked(s);
            out = SEND_FATAL;
        } else if (r == D2_RESULT_NONE) {
            if (fr != D2_OK || ep != D2_PHASE_COMMITTED) {
                d2d_kill_attempt_locked(s);
                out = SEND_FATAL;
            } else {
                /* Engine defers shutdown(SHUT_WR) until plan+queue applied. */
                s->shutdown_done = 1;
            }
        }
        (void)pthread_mutex_unlock(d2d_lock_of(c));
        return out;
    }
    return SEND_FATAL;
}

static size_t d2d_up_write(const void *ctx, void *sess) {
    (void)ctx;
    (void)sess;
    return D2D_UP_WRITE_MAX;
}

static size_t d2d_dgram_frame(const void *ctx, const void *sess, const unsigned char *p,
                              size_t n, unsigned char *out, size_t cap) {
    (void)ctx;
    (void)sess;
    (void)p;
    (void)n;
    (void)out;
    (void)cap;
    return 0;
}

static int d2d_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                       dialer_emit_fn emit, void *arg) {
    (void)ctx;
    (void)sess;
    if (udp) { return -1; }
    if (n == 0) { return 0; }
    if (emit == NULL || d == NULL) { return -1; }
    return emit(arg, d, n);
}

const struct dialer_ops desync_dialer2 = {
    .name = "desync2",
    .caps = DC_NO_UDP6,
    .sess_size = sizeof(struct d2d_sess),
    .peer = d2d_peer,
    .describe = d2d_describe,
    .strerror = d2d_strerror,
    .connect = d2d_connect,
    .connect_failed = d2d_connect_failed,
    .take = d2d_take,
    .close = d2d_close,
    .clear = d2d_clear,
    .fd = d2d_fd,
    .has_data = d2d_has_data,
    .flow_open = d2d_flow_open,
    .send = d2d_send,
    .up_write = d2d_up_write,
    .finish = d2d_finish,
    .due = d2d_due,
    .dgram_frame = d2d_dgram_frame,
    .read = d2d_read,
    .deliver = d2d_deliver,
};
