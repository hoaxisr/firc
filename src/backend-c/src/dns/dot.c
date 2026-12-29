#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier) */

#include "firc/dot.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "firc/dnswire.h"
#include "firc/log.h"
#include "firc/pages.h"

#define FIRC_DOT_SLOTS 64u
#define FIRC_DOT_SLOT_MASK 0x3fu
#define FIRC_DOT_WORKER_STACK ((size_t)256u * 1024u)
#define FIRC_DOT_MAX_INFLIGHT 64u
#define FIRC_DOT_MAX_CONNS 4u
#define FIRC_DOT_MAX_TOTAL_CONNS 8u
#define FIRC_DOT_SPREAD_INFLIGHT 4u
#define FIRC_DOT_CONNECT_TIMEOUT_MS 10000u
#define FIRC_DOT_IDLE_MS 60000u
#define FIRC_DOT_BOOT_DEFAULT_TTL_S 60u
#define FIRC_DOT_BOOT_FAIL_TTL_S 5u
#define FIRC_DOT_BOOT_TIMEOUT_MS 10000u
#define FIRC_DOT_BOOT_MAX_IPS 4u
#define FIRC_DOT_DEFAULT_TIMEOUT_MS 2000u
#define FIRC_DOT_RETRY_MIN_DELAY_MS 150u
#define FIRC_DOT_RETRY_MAX_DELAY_MS 400u
#define FIRC_DOT_RETRY_MIN_REMAIN_MS 50u
#define FIRC_DOT_BUF_SHRINK_CAP 4096u
#define FIRC_DOT_MAX_TX_BUF ((size_t)128u * 1024u)
#define FIRC_DOT_WRITE_CHUNK 16384u
#define FIRC_DOT_EPOLL_MAX 32

typedef struct dot_ticket {
    uint64_t id;
    firc_dot_done_fn fn;
    void *ud;
} dot_ticket_t;

typedef struct dot_url_slot {
    bool active;
    bool seen;
    uint16_t gen;
    uint16_t id;
    char url[FIRC_RESOLVER_URL_MAX + 1];
    firc_dot_spec_t spec;
} dot_url_slot_t;

typedef enum dot_cmd_kind {
    DOT_CMD_QUERY = 0,
    DOT_CMD_CANCEL,
    DOT_CMD_FORGET_MARK,
    DOT_CMD_FORGET_URL,
    DOT_CMD_SET_URL,
    DOT_CMD_BOOT_DONE,
    DOT_CMD_STOP,
} dot_cmd_kind_t;

typedef struct dot_cmd {
    dot_cmd_kind_t kind;
    uint64_t ticket;
    uint64_t deadline_ms;
    uint32_t mark;
    uint16_t url_id;
    uint16_t slot;
    firc_dot_spec_t spec;
    uint8_t *q;
    size_t q_len;
    char host[FIRC_RESOLVER_URL_MAX + 1];
    uint64_t boot_gen;
    firc_ip_t boot_ips[FIRC_DOT_BOOT_MAX_IPS];
    size_t boot_n;
    uint32_t boot_ttl_s;
    struct dot_cmd *next;
} dot_cmd_t;

typedef struct dot_req {
    uint64_t ticket;
    uint64_t deadline_ms;
    uint64_t avoid_conn_id;
    uint32_t mark;
    uint16_t url_id;
    uint8_t *q;
    size_t q_len;
    bool retried;
    bool cancelled;
    struct dot_req *next;
} dot_req_t;

typedef struct dot_inflight {
    bool active;
    bool cancelled;
    bool delivered;
    bool retried;
    bool was_reused;
    uint16_t wire_id;
    uint16_t orig_id;
    uint64_t ticket;
    uint64_t retry_at_ms;
    uint64_t deadline_ms;
    uint8_t *q;
    size_t q_len;
} dot_inflight_t;

typedef enum dot_conn_state {
    DOT_CONN_CONNECTING = 0,
    DOT_CONN_HANDSHAKE,
    DOT_CONN_READY,
} dot_conn_state_t;

typedef struct dot_pool dot_pool_t;

typedef struct dot_conn {
    uint64_t id;
    dot_pool_t *pool;
    int fd;
    SSL *ssl;
    dot_conn_state_t state;
    uint32_t epoll_events;
    bool closing;
    bool draining;
    bool tx_dirty;
    bool want_write;
    bool want_write_for_read;
    bool want_read_for_write;
    bool ever_ready;
    bool had_response;
    uint64_t last_io_ms;
    uint64_t connect_deadline_ms;
    size_t addr_idx;

    uint8_t *tx_buf;
    size_t tx_len;
    size_t tx_off;
    size_t tx_cap;
    size_t tx_retry_len;

    uint8_t *rx_buf;
    size_t rx_len;
    size_t rx_cap;

    uint16_t next_seq;
    size_t n_inflight;
    dot_inflight_t slots[FIRC_DOT_MAX_INFLIGHT];

    struct dot_conn *next;
    struct dot_conn *dead_next;
} dot_conn_t;

typedef struct dot_boot_entry {
    char host[FIRC_RESOLVER_URL_MAX + 1];
    bool resolving;
    bool valid;
    uint64_t boot_gen;
    firc_ip_t ips[FIRC_DOT_BOOT_MAX_IPS];
    size_t n_ips;
    uint64_t expires_ms;
    uint64_t resolve_started_ms;
    struct dot_boot_entry *next;
} dot_boot_entry_t;

struct dot_pool {
    uint16_t url_id;
    uint32_t mark;
    bool has_spec;
    bool needs_dispatch;
    firc_dot_spec_t spec;
    SSL_SESSION *sess;
    dot_conn_t *conns;
    size_t n_conns;
    dot_req_t *wait_head;
    dot_req_t *wait_tail;
    struct dot_pool *next;
};

typedef struct dot_token {
    _Atomic(firc_dot_t *) d;
    _Atomic size_t refs;
} dot_token_t;

struct firc_dot {
    firc_loop_t *loop;
    dot_token_t *token;

    dot_url_slot_t urls[FIRC_DOT_SLOTS];
    dot_ticket_t *tickets;
    size_t n_tickets;
    size_t cap_tickets;
    uint64_t next_ticket;

    firc_dot_resolve_fn resolve_fn;
    void *resolve_ud;
    firc_dot_sock_ops_t sock_ops;
    bool has_sock_ops;
    char *ca_file;

    bool started;
    pthread_t thr;
    pthread_mutex_t mu;
    dot_cmd_t *cmd_head;
    dot_cmd_t *cmd_tail;
    int wake_efd;

    int epfd;
    SSL_CTX *ctx;
    _Atomic bool stop;
    uint64_t next_conn_id;
    dot_url_slot_t w_urls[FIRC_DOT_SLOTS];
    dot_pool_t *pools;
    dot_boot_entry_t *boots;
    dot_conn_t *dead_conns;
};

typedef struct dot_delivery {
    dot_token_t *tok;
    uint64_t ticket;
    uint8_t *resp;
    size_t resp_len;
    firc_dot_status_t st;
} dot_delivery_t;

typedef struct dot_boot_post {
    dot_token_t *tok;
    uint64_t boot_gen;
    char host[FIRC_RESOLVER_URL_MAX + 1];
} dot_boot_post_t;

static uint64_t dot_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static size_t url_slot_index(uint16_t url_id)
{
    return (size_t)(url_id & FIRC_DOT_SLOT_MASK);
}

static int default_sock_open(void *ud, int family, int type)
{
    (void)ud;
    return socket(family, type, 0);
}

static int default_sock_set_mark(void *ud, int fd, uint32_t mark)
{
    (void)ud;
    return setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
}

static void dot_wake(firc_dot_t *d)
{
    if (d->wake_efd < 0) { return; }
    uint64_t v = 1;
    ssize_t n = write(d->wake_efd, &v, sizeof(v));
    (void)n;
}

static void dot_enqueue_cmd(firc_dot_t *d, dot_cmd_t *cmd)
{
    cmd->next = NULL;
    pthread_mutex_lock(&d->mu);
    if (d->cmd_tail != NULL) {
        d->cmd_tail->next = cmd;
    } else {
        d->cmd_head = cmd;
    }
    d->cmd_tail = cmd;
    pthread_mutex_unlock(&d->mu);
    dot_wake(d);
}

static void token_retain(dot_token_t *tok)
{
    atomic_fetch_add_explicit(&tok->refs, 1u, memory_order_relaxed);
}

static void token_release(dot_token_t *tok)
{
    if (tok == NULL) { return; }
    if (atomic_fetch_sub_explicit(&tok->refs, 1u, memory_order_acq_rel) == 1u) { free(tok); }
}

static void dot_deliver_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    dot_delivery_t *del = ud;
    firc_dot_t *d = atomic_load_explicit(&del->tok->d, memory_order_acquire);
    if (d != NULL) {
        for (size_t i = 0; i < d->n_tickets; i++) {
            if (d->tickets[i].id == del->ticket) {
                firc_dot_done_fn fn = d->tickets[i].fn;
                void *fn_ud = d->tickets[i].ud;
                d->tickets[i] = d->tickets[--d->n_tickets];
                if (fn != NULL) { fn(fn_ud, del->resp, del->resp_len, del->st); }
                break;
            }
        }
    }
    token_release(del->tok);
    free(del->resp);
    free(del);
}

static void dot_deliver_drop(void *ud)
{
    dot_delivery_t *del = ud;
    token_release(del->tok);
    free(del->resp);
    free(del);
}

static void worker_deliver(firc_dot_t *d, uint64_t ticket, const uint8_t *resp, size_t resp_len, firc_dot_status_t st)
{
    if (ticket == 0 || d->loop == NULL || d->token == NULL) { return; }
    dot_delivery_t *del = calloc(1, sizeof(*del));
    if (del == NULL) { return; }
    token_retain(d->token);
    del->tok = d->token;
    del->ticket = ticket;
    del->st = st;
    if (resp != NULL && resp_len > 0) {
        del->resp = malloc(resp_len);
        if (del->resp == NULL) {
            token_release(del->tok);
            free(del);
            return;
        }
        memcpy(del->resp, resp, resp_len);
        del->resp_len = resp_len;
    }
    if (firc_loop_post_with_drop(d->loop, dot_deliver_cb, del, dot_deliver_drop) != FIRC_OK) {
        token_release(del->tok);
        free(del->resp);
        free(del);
    }
}

static void post_boot_empty(firc_dot_t *d, const char *host, uint64_t boot_gen)
{
    if (d == NULL || !d->started) { return; }
    dot_cmd_t *cmd = calloc(1, sizeof(*cmd));
    if (cmd == NULL) { return; }
    cmd->kind = DOT_CMD_BOOT_DONE;
    cmd->boot_gen = boot_gen;
    snprintf(cmd->host, sizeof(cmd->host), "%s", host);
    dot_enqueue_cmd(d, cmd);
}

static void on_bootstrap_resolved(void *ud, const firc_ip_t *ips, size_t n_ips, uint32_t ttl_s)
{
    dot_boot_post_t *ctx = ud;
    firc_dot_t *d = atomic_load_explicit(&ctx->tok->d, memory_order_acquire);
    if (d != NULL && d->started) {
        dot_cmd_t *cmd = calloc(1, sizeof(*cmd));
        if (cmd != NULL) {
            cmd->kind = DOT_CMD_BOOT_DONE;
            cmd->boot_gen = ctx->boot_gen;
            snprintf(cmd->host, sizeof(cmd->host), "%s", ctx->host);
            size_t take = n_ips < FIRC_DOT_BOOT_MAX_IPS ? n_ips : FIRC_DOT_BOOT_MAX_IPS;
            size_t valid = 0;
            for (size_t i = 0; i < take; i++) {
                if ((ips[i].len == 4 || ips[i].len == 16) && !firc_resolver_ip_is_sink(&ips[i])) {
                    cmd->boot_ips[valid++] = ips[i];
                }
            }
            cmd->boot_n = valid;
            cmd->boot_ttl_s = ttl_s;
            dot_enqueue_cmd(d, cmd);
        }
    }
    token_release(ctx->tok);
    free(ctx);
}

static void dot_boot_req_cb(firc_loop_t *loop, void *ud)
{
    (void)loop;
    dot_boot_post_t *bp = ud;
    firc_dot_t *d = atomic_load_explicit(&bp->tok->d, memory_order_acquire);
    if (d != NULL && d->resolve_fn != NULL && d->resolve_fn(d->resolve_ud, bp->host, on_bootstrap_resolved, bp)) {
        return;
    }
    post_boot_empty(d, bp->host, bp->boot_gen);
    token_release(bp->tok);
    free(bp);
}

static void dot_boot_req_drop(void *ud)
{
    dot_boot_post_t *bp = ud;
    firc_dot_t *d = atomic_load_explicit(&bp->tok->d, memory_order_acquire);
    post_boot_empty(d, bp->host, bp->boot_gen);
    token_release(bp->tok);
    free(bp);
}

static void boot_mark_failed(dot_boot_entry_t *b, uint64_t now)
{
    b->resolving = false;
    b->valid = true;
    b->n_ips = 0;
    b->expires_ms = now + (uint64_t)FIRC_DOT_BOOT_FAIL_TTL_S * 1000u;
}

static bool worker_request_bootstrap(firc_dot_t *d, dot_boot_entry_t *b)
{
    uint64_t now = dot_now_ms();
    if (d->loop == NULL || d->token == NULL) {
        boot_mark_failed(b, now);
        return false;
    }
    dot_boot_post_t *bp = calloc(1, sizeof(*bp));
    if (bp == NULL) {
        boot_mark_failed(b, now);
        return false;
    }
    if (++b->boot_gen == 0) { b->boot_gen = 1; }
    token_retain(d->token);
    bp->tok = d->token;
    bp->boot_gen = b->boot_gen;
    snprintf(bp->host, sizeof(bp->host), "%s", b->host);
    b->resolving = true;
    b->resolve_started_ms = now;
    if (firc_loop_post_with_drop(d->loop, dot_boot_req_cb, bp, dot_boot_req_drop) != FIRC_OK) {
        token_release(bp->tok);
        free(bp);
        boot_mark_failed(b, now);
        return false;
    }
    return true;
}

static void dot_req_free_one(dot_req_t *r)
{
    free(r->q);
    free(r);
}

static bool pool_has_other_ticket(const dot_pool_t *pool, const dot_conn_t *skip_conn, uint64_t ticket);

static void worker_fail_req(firc_dot_t *d, dot_pool_t *pool, dot_req_t *r, firc_dot_status_t st)
{
    if (!r->cancelled && !pool_has_other_ticket(pool, NULL, r->ticket)) { worker_deliver(d, r->ticket, NULL, 0, st); }
    dot_req_free_one(r);
}

static void worker_reap_dead(firc_dot_t *d)
{
    while (d->dead_conns != NULL) {
        dot_conn_t *c = d->dead_conns;
        d->dead_conns = c->dead_next;
        free(c);
    }
}

static dot_conn_t *worker_find_conn_by_id(firc_dot_t *d, uint64_t id)
{
    if (id == 0) { return NULL; }
    for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
        for (dot_conn_t *c = p->conns; c != NULL; c = c->next) {
            if (c->id == id && !c->closing) { return c; }
        }
    }
    return NULL;
}

static size_t pool_active_conns(const dot_pool_t *pool)
{
    size_t n = 0;
    for (const dot_conn_t *c = pool->conns; c != NULL; c = c->next) {
        if (!c->closing && !c->draining) { n++; }
    }
    return n;
}

static bool pool_has_other_ticket(const dot_pool_t *pool, const dot_conn_t *skip_conn, uint64_t ticket)
{
    if (pool == NULL || ticket == 0) { return false; }
    for (const dot_req_t *r = pool->wait_head; r != NULL; r = r->next) {
        if (!r->cancelled && r->ticket == ticket) { return true; }
    }
    for (const dot_conn_t *c = pool->conns; c != NULL; c = c->next) {
        if (c == skip_conn || c->closing) { continue; }
        for (size_t i = 0; i < FIRC_DOT_MAX_INFLIGHT; i++) {
            if (c->slots[i].active && !c->slots[i].cancelled && !c->slots[i].delivered &&
                c->slots[i].ticket == ticket) {
                return true;
            }
        }
    }
    return false;
}

static void pool_mark_ticket_delivered(dot_pool_t *pool, uint64_t ticket)
{
    if (pool == NULL || ticket == 0) { return; }
    for (dot_req_t *r = pool->wait_head; r != NULL; r = r->next) {
        if (r->ticket == ticket) { r->cancelled = true; }
    }
    for (dot_conn_t *c = pool->conns; c != NULL; c = c->next) {
        if (c->closing) { continue; }
        for (size_t i = 0; i < FIRC_DOT_MAX_INFLIGHT; i++) {
            if (c->slots[i].active && c->slots[i].ticket == ticket) { c->slots[i].delivered = true; }
        }
    }
}

static void conn_epoll_update(firc_dot_t *d, dot_conn_t *c)
{
    if (c->closing || c->fd < 0 || d->epfd < 0) { return; }
    uint32_t ev = 0;
    if (c->state == DOT_CONN_CONNECTING) {
        ev = EPOLLOUT;
    } else if (c->state == DOT_CONN_HANDSHAKE) {
        ev = EPOLLIN;
        if (c->want_write) { ev |= EPOLLOUT; }
    } else {
        if (c->want_read_for_write) {
            ev = EPOLLIN;
        } else if (c->want_write_for_read) {
            ev = EPOLLOUT;
        } else {
            ev = EPOLLIN;
            if (c->tx_len > c->tx_off || c->want_write) { ev |= EPOLLOUT; }
        }
    }
    if (ev == c->epoll_events) { return; }
    struct epoll_event e = {0};
    e.events = ev;
    e.data.u64 = c->id;
    uint32_t op = c->epoll_events == 0 ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
    if (epoll_ctl(d->epfd, (int)op, c->fd, &e) == 0) { c->epoll_events = ev; }
}

static void pool_push_wait(dot_pool_t *pool, dot_req_t *r)
{
    r->next = NULL;
    if (pool->wait_tail != NULL) {
        pool->wait_tail->next = r;
    } else {
        pool->wait_head = r;
    }
    pool->wait_tail = r;
}

static dot_req_t *pool_pop_wait(dot_pool_t *pool)
{
    dot_req_t *r = pool->wait_head;
    if (r == NULL) { return NULL; }
    pool->wait_head = r->next;
    if (pool->wait_head == NULL) { pool->wait_tail = NULL; }
    r->next = NULL;
    return r;
}

static void conn_close(firc_dot_t *d, dot_conn_t *c, firc_dot_status_t st, bool allow_retry)
{
    if (c == NULL || c->closing) { return; }
    c->closing = true;
    dot_pool_t *pool = c->pool;
    if (pool != NULL) {
        dot_conn_t **pp = &pool->conns;
        while (*pp != NULL) {
            if (*pp == c) {
                *pp = c->next;
                pool->n_conns--;
                break;
            }
            pp = &(*pp)->next;
        }
    }
    c->next = NULL;

    if (c->ssl != NULL) {
        if (c->state == DOT_CONN_READY && c->fd >= 0) { (void)SSL_shutdown(c->ssl); }
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd >= 0) {
        if (d->epfd >= 0 && c->epoll_events != 0) { (void)epoll_ctl(d->epfd, EPOLL_CTL_DEL, c->fd, NULL); }
        close(c->fd);
        c->fd = -1;
        c->epoll_events = 0;
    }

    uint64_t now = dot_now_ms();
    for (size_t i = 0; i < FIRC_DOT_MAX_INFLIGHT; i++) {
        dot_inflight_t *sl = &c->slots[i];
        if (!sl->active) { continue; }
        if (!sl->cancelled && !sl->delivered && allow_retry && sl->was_reused && !sl->retried && sl->q != NULL &&
            now < sl->deadline_ms && pool != NULL) {
            dot_req_t *retry = calloc(1, sizeof(*retry));
            if (retry != NULL) {
                retry->ticket = sl->ticket;
                retry->deadline_ms = sl->deadline_ms;
                retry->avoid_conn_id = c->id;
                retry->mark = pool->mark;
                retry->url_id = pool->url_id;
                retry->q = sl->q;
                retry->q_len = sl->q_len;
                retry->retried = true;
                sl->q = NULL;
                sl->active = false;
                pool_push_wait(pool, retry);
                continue;
            }
        }
        if (!sl->cancelled && !sl->delivered && !pool_has_other_ticket(pool, c, sl->ticket)) {
            worker_deliver(d, sl->ticket, NULL, 0, st);
        }
        free(sl->q);
        sl->q = NULL;
        sl->active = false;
    }
    c->n_inflight = 0;

    free(c->tx_buf);
    c->tx_buf = NULL;
    c->tx_len = 0;
    c->tx_off = 0;
    c->tx_cap = 0;
    c->tx_retry_len = 0;
    free(c->rx_buf);
    c->rx_buf = NULL;
    c->rx_len = 0;
    c->rx_cap = 0;

    c->dead_next = d->dead_conns;
    d->dead_conns = c;
}

static void pool_fail_all_waiters(firc_dot_t *d, dot_pool_t *pool, firc_dot_status_t st)
{
    dot_req_t *r;
    while ((r = pool_pop_wait(pool)) != NULL) {
        if (!r->cancelled && !pool_has_other_ticket(pool, NULL, r->ticket)) {
            worker_deliver(d, r->ticket, NULL, 0, st);
        }
        dot_req_free_one(r);
    }
}

static void pool_destroy(firc_dot_t *d, dot_pool_t *pool, firc_dot_status_t st)
{
    while (pool->conns != NULL) { conn_close(d, pool->conns, st, false); }
    pool_fail_all_waiters(d, pool, st);
    if (pool->sess != NULL) {
        SSL_SESSION_free(pool->sess);
        pool->sess = NULL;
    }
    free(pool);
}

static dot_pool_t *worker_find_pool(firc_dot_t *d, uint16_t url_id, uint32_t mark, bool create)
{
    for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
        if (p->url_id == url_id && p->mark == mark) { return p; }
    }
    if (!create) { return NULL; }
    size_t idx = url_slot_index(url_id);
    if (idx == 0 || idx >= FIRC_DOT_SLOTS || !d->w_urls[idx].active || d->w_urls[idx].id != url_id) { return NULL; }
    dot_pool_t *p = calloc(1, sizeof(*p));
    if (p == NULL) { return NULL; }
    p->url_id = url_id;
    p->mark = mark;
    p->has_spec = true;
    p->spec = d->w_urls[idx].spec;
    p->next = d->pools;
    d->pools = p;
    return p;
}

static void worker_drop_pools_by_mark(firc_dot_t *d, uint32_t mark, firc_dot_status_t st)
{
    dot_pool_t **pp = &d->pools;
    while (*pp != NULL) {
        if ((*pp)->mark == mark) {
            dot_pool_t *dead = *pp;
            *pp = dead->next;
            pool_destroy(d, dead, st);
        } else {
            pp = &(*pp)->next;
        }
    }
}

static void worker_drop_pools_by_url(firc_dot_t *d, uint16_t url_id, firc_dot_status_t st)
{
    dot_pool_t **pp = &d->pools;
    while (*pp != NULL) {
        if ((*pp)->url_id == url_id) {
            dot_pool_t *dead = *pp;
            *pp = dead->next;
            pool_destroy(d, dead, st);
        } else {
            pp = &(*pp)->next;
        }
    }
}

static dot_boot_entry_t *worker_get_boot(firc_dot_t *d, const char *host, bool create)
{
    for (dot_boot_entry_t *b = d->boots; b != NULL; b = b->next) {
        if (strcasecmp(b->host, host) == 0) { return b; }
    }
    if (!create) { return NULL; }
    dot_boot_entry_t *b = calloc(1, sizeof(*b));
    if (b == NULL) { return NULL; }
    snprintf(b->host, sizeof(b->host), "%s", host);
    b->next = d->boots;
    d->boots = b;
    return b;
}

static size_t pool_target_addrs(firc_dot_t *d, dot_pool_t *pool, firc_ip_t *out_ips, size_t cap, bool *resolving)
{
    *resolving = false;
    if (pool->spec.literal_ip.len != 0) {
        if (cap > 0) { out_ips[0] = pool->spec.literal_ip; }
        return cap > 0 ? 1u : 0u;
    }
    dot_boot_entry_t *b = worker_get_boot(d, pool->spec.host, true);
    if (b == NULL) { return 0; }
    uint64_t now = dot_now_ms();
    if (b->resolving && now >= b->resolve_started_ms + FIRC_DOT_BOOT_TIMEOUT_MS) {
        boot_mark_failed(b, now);
    }
    if (b->valid && now < b->expires_ms) {
        size_t take = b->n_ips < cap ? b->n_ips : cap;
        for (size_t i = 0; i < take; i++) { out_ips[i] = b->ips[i]; }
        return take;
    }
    if (!b->resolving) {
        (void)worker_request_bootstrap(d, b);
    }
    *resolving = b->resolving;
    return 0;
}

static void ip_to_sockaddr(const firc_ip_t *ip, uint16_t port, struct sockaddr_storage *ss, socklen_t *len)
{
    memset(ss, 0, sizeof(*ss));
    if (ip->len == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr.s_addr, ip->b, 4);
        *len = (socklen_t)sizeof(*s4);
    } else {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        memcpy(s6->sin6_addr.s6_addr, ip->b, 16);
        *len = (socklen_t)sizeof(*s6);
    }
}

static bool conn_setup_ssl(firc_dot_t *d, dot_conn_t *c)
{
    dot_pool_t *pool = c->pool;
    SSL *ssl = SSL_new(d->ctx);
    if (ssl == NULL) { return false; }
    if (SSL_set_fd(ssl, c->fd) != 1) {
        SSL_free(ssl);
        return false;
    }
    SSL_set_app_data(ssl, pool);

    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    if (param == NULL) {
        SSL_free(ssl);
        return false;
    }
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);

    const char *verify_host = NULL;
    if (pool->spec.sni[0] != '\0') {
        verify_host = pool->spec.sni;
    } else if (pool->spec.literal_ip.len == 0) {
        verify_host = pool->spec.host;
    }

    if (verify_host != NULL) {
        if (SSL_set_tlsext_host_name(ssl, verify_host) != 1 || X509_VERIFY_PARAM_set1_host(param, verify_host, 0) != 1) {
            SSL_free(ssl);
            return false;
        }
    } else {
        if (X509_VERIFY_PARAM_set1_ip(param, pool->spec.literal_ip.b, pool->spec.literal_ip.len) != 1) {
            SSL_free(ssl);
            return false;
        }
    }

    if (pool->sess != NULL) {
        SSL_SESSION *dup = SSL_SESSION_dup(pool->sess);
        if (dup != NULL) {
            (void)SSL_set_session(ssl, dup);
            SSL_SESSION_free(dup);
        }
    }
    c->ssl = ssl;
    return true;
}

static void conn_drive_handshake(firc_dot_t *d, dot_conn_t *c);

static bool conn_enqueue_req(dot_conn_t *c, dot_req_t *r)
{
    if (c->closing || c->draining || c->state != DOT_CONN_READY) { return false; }
    size_t slot_idx = FIRC_DOT_MAX_INFLIGHT;
    for (size_t i = 0; i < FIRC_DOT_MAX_INFLIGHT; i++) {
        if (!c->slots[i].active) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx == FIRC_DOT_MAX_INFLIGHT || r->q_len < 2 || r->q_len > FIRC_DNS_MAX_MSG) { return false; }

    size_t frame_len = 2u + r->q_len;
    if (c->tx_off == c->tx_len) {
        c->tx_off = 0;
        c->tx_len = 0;
    } else if (c->tx_off > 0 && c->tx_len + frame_len > c->tx_cap) {
        size_t rem = c->tx_len - c->tx_off;
        memmove(c->tx_buf, c->tx_buf + c->tx_off, rem);
        c->tx_len = rem;
        c->tx_off = 0;
    }
    if (c->tx_len + frame_len > c->tx_cap) {
        size_t ncap = c->tx_cap ? c->tx_cap : 1024u;
        while (ncap < c->tx_len + frame_len) { ncap *= 2u; }
        uint8_t *nb = realloc(c->tx_buf, ncap);
        if (nb == NULL) { return false; }
        c->tx_buf = nb;
        c->tx_cap = ncap;
    }

    uint16_t wire_id = (uint16_t)((((unsigned)c->next_seq++ & 0x3ffu) << 6u) | (unsigned)slot_idx);
    uint8_t *dst = c->tx_buf + c->tx_len;
    dst[0] = (uint8_t)(r->q_len >> 8);
    dst[1] = (uint8_t)(r->q_len & 0xffu);
    memcpy(dst + 2, r->q, r->q_len);
    uint16_t orig_id = (uint16_t)(((uint16_t)r->q[0] << 8) | r->q[1]);
    dst[2] = (uint8_t)(wire_id >> 8);
    dst[3] = (uint8_t)(wire_id & 0xffu);
    c->tx_len += frame_len;

    uint64_t now = dot_now_ms();
    uint64_t retry_at = 0;
    if (!r->retried && !r->cancelled && r->deadline_ms > now) {
        uint64_t budget = r->deadline_ms - now;
        if (budget >= (uint64_t)FIRC_DOT_RETRY_MIN_REMAIN_MS * 2u) {
            uint64_t delay = budget / 2u;
            if (delay > FIRC_DOT_RETRY_MAX_DELAY_MS) { delay = FIRC_DOT_RETRY_MAX_DELAY_MS; }
            if (delay < FIRC_DOT_RETRY_MIN_DELAY_MS &&
                budget > FIRC_DOT_RETRY_MIN_DELAY_MS + FIRC_DOT_RETRY_MIN_REMAIN_MS) {
                delay = FIRC_DOT_RETRY_MIN_DELAY_MS;
            }
            retry_at = now + delay;
        }
    }

    dot_inflight_t *sl = &c->slots[slot_idx];
    sl->active = true;
    sl->cancelled = r->cancelled;
    sl->delivered = false;
    sl->retried = r->retried;
    sl->was_reused = c->had_response;
    sl->wire_id = wire_id;
    sl->orig_id = orig_id;
    sl->ticket = r->ticket;
    sl->retry_at_ms = retry_at;
    sl->deadline_ms = r->deadline_ms;
    sl->q = r->q;
    sl->q_len = r->q_len;
    r->q = NULL;
    c->n_inflight++;
    free(r);
    return true;
}

static void conn_flush_tx(firc_dot_t *d, dot_conn_t *c)
{
    if (c->closing) { return; }
    c->want_write = false;
    c->want_read_for_write = false;
    while (c->tx_off < c->tx_len) {
        size_t avail = c->tx_len - c->tx_off;
        size_t chunk = c->tx_retry_len > 0 ? c->tx_retry_len : (avail > FIRC_DOT_WRITE_CHUNK ? FIRC_DOT_WRITE_CHUNK : avail);
        if (chunk > avail) { chunk = avail; }
        int n = SSL_write(c->ssl, c->tx_buf + c->tx_off, (int)chunk);
        if (n > 0) {
            c->tx_off += (size_t)n;
            c->tx_retry_len = 0;
            c->last_io_ms = dot_now_ms();
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_WRITE) {
            c->want_write = true;
            c->tx_retry_len = chunk;
            break;
        }
        if (err == SSL_ERROR_WANT_READ) {
            c->want_read_for_write = true;
            c->tx_retry_len = chunk;
            break;
        }
        conn_close(d, c, FIRC_DOT_NET, true);
        return;
    }
    if (c->tx_off == c->tx_len) {
        c->tx_off = 0;
        c->tx_len = 0;
        c->tx_retry_len = 0;
        if (c->tx_cap > FIRC_DOT_BUF_SHRINK_CAP && c->n_inflight == 0) {
            free(c->tx_buf);
            c->tx_buf = NULL;
            c->tx_cap = 0;
        }
    }
    conn_epoll_update(d, c);
}

static dot_conn_t *pool_pick_ready_conn(dot_pool_t *pool, uint64_t avoid_conn_id)
{
    dot_conn_t *best = NULL;
    for (dot_conn_t *c = pool->conns; c != NULL; c = c->next) {
        if (c->closing || c->draining || c->state != DOT_CONN_READY) { continue; }
        if (avoid_conn_id != 0 && c->id == avoid_conn_id) { continue; }
        if (c->n_inflight >= FIRC_DOT_MAX_INFLIGHT) { continue; }
        if (c->tx_len - c->tx_off >= FIRC_DOT_MAX_TX_BUF) { continue; }
        if (best == NULL || c->n_inflight < best->n_inflight) { best = c; }
    }
    return best;
}

static void pool_evict_draining_if_needed(firc_dot_t *d, dot_pool_t *pool)
{
    while (pool->n_conns >= FIRC_DOT_MAX_TOTAL_CONNS) {
        dot_conn_t *victim = NULL;
        for (dot_conn_t *c = pool->conns; c != NULL; c = c->next) {
            if (c->closing || !c->draining) { continue; }
            if (victim == NULL || c->n_inflight < victim->n_inflight ||
                (c->n_inflight == victim->n_inflight && c->id < victim->id)) {
                victim = c;
            }
        }
        if (victim == NULL) { break; }
        conn_close(d, victim, FIRC_DOT_NET, false);
    }
}

static bool pool_open_conn(firc_dot_t *d, dot_pool_t *pool, size_t addr_idx, firc_dot_status_t *out_err)
{
    *out_err = FIRC_DOT_NET;
    pool_evict_draining_if_needed(d, pool);
    if (pool->n_conns >= FIRC_DOT_MAX_TOTAL_CONNS) { return false; }
    firc_ip_t ips[FIRC_DOT_BOOT_MAX_IPS];
    bool resolving = false;
    size_t n_ips = pool_target_addrs(d, pool, ips, FIRC_DOT_BOOT_MAX_IPS, &resolving);
    if (n_ips == 0 || addr_idx >= n_ips) { return false; }

    const firc_ip_t *ip = &ips[addr_idx];
    int fam = ip->len == 16 ? AF_INET6 : AF_INET;
    pthread_mutex_lock(&d->mu);
    firc_dot_sock_ops_t sops = d->sock_ops;
    bool use_sops = d->has_sock_ops;
    pthread_mutex_unlock(&d->mu);
    int (*open_fn)(void *, int, int) = use_sops && sops.open != NULL ? sops.open : default_sock_open;
    int (*mark_fn)(void *, int, uint32_t) = use_sops && sops.set_mark != NULL ? sops.set_mark : default_sock_set_mark;

    int fd = open_fn(sops.ud, fam, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) { return false; }
    if (pool->mark != 0 && mark_fn(sops.ud, fd, pool->mark) != 0) {
        close(fd);
        *out_err = FIRC_DOT_MARK_REFUSED;
        return false;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct sockaddr_storage ss;
    socklen_t slen = 0;
    ip_to_sockaddr(ip, pool->spec.port, &ss, &slen);
    int rc = connect(fd, (const struct sockaddr *)&ss, slen);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return false;
    }

    dot_conn_t *c = calloc(1, sizeof(*c));
    if (c == NULL) {
        close(fd);
        return false;
    }
    uint64_t cid = ++d->next_conn_id;
    if (cid == 0) { cid = ++d->next_conn_id; }
    uint64_t now = dot_now_ms();
    c->id = cid;
    c->pool = pool;
    c->fd = fd;
    c->addr_idx = addr_idx;
    c->last_io_ms = now;
    c->connect_deadline_ms = now + FIRC_DOT_CONNECT_TIMEOUT_MS;
    c->state = (rc == 0) ? DOT_CONN_HANDSHAKE : DOT_CONN_CONNECTING;
    c->next = pool->conns;
    pool->conns = c;
    pool->n_conns++;

    if (c->state == DOT_CONN_HANDSHAKE) {
        if (!conn_setup_ssl(d, c)) {
            conn_close(d, c, FIRC_DOT_NET, false);
            return false;
        }
        conn_drive_handshake(d, c);
        return !c->closing;
    }
    conn_epoll_update(d, c);
    return true;
}

static void pool_try_connect_from(firc_dot_t *d, dot_pool_t *pool, size_t start_idx)
{
    firc_ip_t ips[FIRC_DOT_BOOT_MAX_IPS];
    bool resolving = false;
    size_t n_ips = pool_target_addrs(d, pool, ips, FIRC_DOT_BOOT_MAX_IPS, &resolving);
    for (size_t idx = start_idx; idx < n_ips; idx++) {
        firc_dot_status_t err = FIRC_DOT_NET;
        if (pool_open_conn(d, pool, idx, &err)) { return; }
        if (err == FIRC_DOT_MARK_REFUSED) {
            pool_fail_all_waiters(d, pool, FIRC_DOT_MARK_REFUSED);
            return;
        }
    }
    if (pool_active_conns(pool) == 0 && !resolving && pool->wait_head != NULL) {
        pool_fail_all_waiters(d, pool, FIRC_DOT_NET);
    }
}

static void pool_dispatch(firc_dot_t *d, dot_pool_t *pool)
{
    pool->needs_dispatch = false;

    for (unsigned pass = 0; pass < 2u; pass++) {
        bool any_enqueued = false;
        dot_req_t **rp = &pool->wait_head;
        pool->wait_tail = NULL;
        while (*rp != NULL) {
            dot_req_t *r = *rp;
            if (r->cancelled) {
                *rp = r->next;
                dot_req_free_one(r);
                continue;
            }
            dot_conn_t *c = pool_pick_ready_conn(pool, r->avoid_conn_id);
            if (c != NULL) {
                *rp = r->next;
                r->next = NULL;
                if (!conn_enqueue_req(c, r)) {
                    worker_fail_req(d, pool, r, FIRC_DOT_NET);
                    continue;
                }
                c->tx_dirty = true;
                any_enqueued = true;
                continue;
            }
            pool->wait_tail = r;
            rp = &r->next;
        }

        bool any_closed = false;
        for (dot_conn_t *c = pool->conns; c != NULL;) {
            dot_conn_t *next_c = c->next;
            if (!c->closing && c->tx_dirty) {
                c->tx_dirty = false;
                if (!c->want_write && !c->want_read_for_write && !c->want_write_for_read) {
                    conn_flush_tx(d, c);
                    if (c->closing) { any_closed = true; }
                } else {
                    conn_epoll_update(d, c);
                }
            }
            c = next_c;
        }

        if (!any_closed || !any_enqueued || pool->wait_head == NULL) { break; }
    }

    size_t active = 0;
    size_t connecting = 0;
    size_t min_ready_inflight = FIRC_DOT_MAX_INFLIGHT;
    bool have_ready = false;
    for (dot_conn_t *c = pool->conns; c != NULL; c = c->next) {
        if (c->closing || c->draining) { continue; }
        active++;
        if (c->state != DOT_CONN_READY) {
            connecting++;
        } else {
            have_ready = true;
            if (c->n_inflight < min_ready_inflight) { min_ready_inflight = c->n_inflight; }
        }
    }

    bool need_conn = false;
    if (active < FIRC_DOT_MAX_CONNS &&
        ((pool->wait_head != NULL && (active == 0 || connecting == 0)) ||
         (have_ready && connecting == 0 && min_ready_inflight >= FIRC_DOT_SPREAD_INFLIGHT))) {
        need_conn = true;
    }
    if (need_conn) { pool_try_connect_from(d, pool, 0); }
}

static void conn_drive_handshake(firc_dot_t *d, dot_conn_t *c)
{
    int rc = SSL_connect(c->ssl);
    if (rc == 1) {
        dot_pool_t *pool = c->pool;
        if (SSL_get_verify_result(c->ssl) != X509_V_OK) {
            if (pool != NULL && pool->sess != NULL && SSL_session_reused(c->ssl)) {
                SSL_SESSION_free(pool->sess);
                pool->sess = NULL;
            }
            conn_close(d, c, FIRC_DOT_NET, false);
            if (pool != NULL && pool_active_conns(pool) == 0) { pool_fail_all_waiters(d, pool, FIRC_DOT_NET); }
            return;
        }
        c->state = DOT_CONN_READY;
        c->ever_ready = true;
        c->want_write = false;
        c->last_io_ms = dot_now_ms();
        conn_epoll_update(d, c);
        if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
        return;
    }
    int err = SSL_get_error(c->ssl, rc);
    if (err == SSL_ERROR_WANT_READ) {
        c->want_write = false;
        conn_epoll_update(d, c);
        return;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        c->want_write = true;
        conn_epoll_update(d, c);
        return;
    }

    dot_pool_t *pool = c->pool;
    size_t next_idx = c->addr_idx + 1u;
    bool try_next = !c->ever_ready;
    if (pool != NULL && pool->sess != NULL && SSL_session_reused(c->ssl)) {
        SSL_SESSION_free(pool->sess);
        pool->sess = NULL;
    }
    conn_close(d, c, FIRC_DOT_NET, false);
    if (pool != NULL && pool_active_conns(pool) == 0 && pool->wait_head != NULL && try_next) {
        pool_try_connect_from(d, pool, next_idx);
    } else if (pool != NULL && pool_active_conns(pool) == 0 && pool->wait_head != NULL) {
        pool_fail_all_waiters(d, pool, FIRC_DOT_NET);
    }
}

static bool conn_process_rx_frames(firc_dot_t *d, dot_conn_t *c)
{
    size_t off = 0;
    while (c->rx_len - off >= 2u) {
        uint16_t flen = (uint16_t)(((uint16_t)c->rx_buf[off] << 8) | c->rx_buf[off + 1u]);
        if (flen < FIRC_DNS_HEADER_LEN) { return false; }
        if (c->rx_len - off < 2u + (size_t)flen) { break; }
        uint8_t *frame = c->rx_buf + off + 2u;
        uint16_t rid = (uint16_t)(((uint16_t)frame[0] << 8) | frame[1]);
        size_t sidx = (size_t)(rid & (FIRC_DOT_MAX_INFLIGHT - 1u));
        dot_inflight_t *sl = &c->slots[sidx];
        if (sl->active && sl->wire_id == rid) {
            c->had_response = true;
            frame[0] = (uint8_t)(sl->orig_id >> 8);
            frame[1] = (uint8_t)(sl->orig_id & 0xffu);
            if (!sl->cancelled && !sl->delivered) {
                worker_deliver(d, sl->ticket, frame, flen, FIRC_DOT_OK);
                pool_mark_ticket_delivered(c->pool, sl->ticket);
            }
            free(sl->q);
            sl->q = NULL;
            sl->active = false;
            c->n_inflight--;
        }
        off += 2u + (size_t)flen;
    }
    if (off > 0) {
        size_t rem = c->rx_len - off;
        if (rem > 0) { memmove(c->rx_buf, c->rx_buf + off, rem); }
        c->rx_len = rem;
    }
    if (c->rx_len == 0 && c->rx_cap > FIRC_DOT_BUF_SHRINK_CAP && c->n_inflight == 0) {
        free(c->rx_buf);
        c->rx_buf = NULL;
        c->rx_cap = 0;
    }
    return true;
}

static void conn_read_rx(firc_dot_t *d, dot_conn_t *c)
{
    if (c->closing) { return; }
    dot_pool_t *pool = c->pool;
    c->want_write_for_read = false;
    for (;;) {
        if (c->rx_cap - c->rx_len < 2048u) {
            size_t ncap = c->rx_cap ? c->rx_cap * 2u : 2048u;
            if (ncap < c->rx_len + 2048u) { ncap = c->rx_len + 2048u; }
            if (ncap > 65535u + 2u + 4096u) { ncap = 65535u + 2u + 4096u; }
            if (ncap <= c->rx_len) {
                conn_close(d, c, FIRC_DOT_NET, true);
                if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
                return;
            }
            uint8_t *nb = realloc(c->rx_buf, ncap);
            if (nb == NULL) {
                conn_close(d, c, FIRC_DOT_NET, true);
                if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
                return;
            }
            c->rx_buf = nb;
            c->rx_cap = ncap;
        }
        int space = (int)(c->rx_cap - c->rx_len);
        int n = SSL_read(c->ssl, c->rx_buf + c->rx_len, space);
        if (n > 0) {
            c->rx_len += (size_t)n;
            c->last_io_ms = dot_now_ms();
            if (!conn_process_rx_frames(d, c)) {
                conn_close(d, c, FIRC_DOT_NET, true);
                if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
                return;
            }
            if (c->draining && c->n_inflight == 0) {
                conn_close(d, c, FIRC_DOT_NET, false);
                if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
                return;
            }
            if (SSL_pending(c->ssl) == 0 && (size_t)n < (size_t)space) { break; }
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_READ) { break; }
        if (err == SSL_ERROR_WANT_WRITE) {
            c->want_write_for_read = true;
            conn_epoll_update(d, c);
            break;
        }
        conn_close(d, c, FIRC_DOT_NET, true);
        if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
        return;
    }
    if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
    if (!c->closing) { conn_epoll_update(d, c); }
}

static void conn_on_event(firc_dot_t *d, dot_conn_t *c, uint32_t events)
{
    if (c->closing) { return; }
    if (c->state == DOT_CONN_CONNECTING) {
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        if ((events & (EPOLLERR | EPOLLHUP)) != 0 || getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 ||
            so_err != 0) {
            dot_pool_t *pool = c->pool;
            size_t next_idx = c->addr_idx + 1u;
            bool try_next = !c->ever_ready;
            conn_close(d, c, FIRC_DOT_NET, false);
            if (pool != NULL && pool_active_conns(pool) == 0 && pool->wait_head != NULL && try_next) {
                pool_try_connect_from(d, pool, next_idx);
            } else if (pool != NULL && pool_active_conns(pool) == 0 && pool->wait_head != NULL) {
                pool_fail_all_waiters(d, pool, FIRC_DOT_NET);
            }
            return;
        }
        c->state = DOT_CONN_HANDSHAKE;
        c->last_io_ms = dot_now_ms();
        if (!conn_setup_ssl(d, c)) {
            dot_pool_t *pool = c->pool;
            conn_close(d, c, FIRC_DOT_NET, false);
            if (pool != NULL && pool_active_conns(pool) == 0) { pool_fail_all_waiters(d, pool, FIRC_DOT_NET); }
            return;
        }
        conn_drive_handshake(d, c);
        return;
    }

    if (c->state == DOT_CONN_HANDSHAKE) {
        conn_drive_handshake(d, c);
        return;
    }

    dot_pool_t *pool = c->pool;
    if (c->want_write_for_read) {
        if ((events & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0) {
            conn_read_rx(d, c);
            if (c->closing) { return; }
        }
        if (c->want_write_for_read) { return; }
    }
    bool try_tx = ((events & EPOLLOUT) != 0 && !c->want_read_for_write && (c->tx_len > c->tx_off || c->want_write)) ||
                  ((events & EPOLLIN) != 0 && c->want_read_for_write);
    if (try_tx) {
        conn_flush_tx(d, c);
        if (c->closing) {
            if (pool != NULL && pool->wait_head != NULL) { pool_dispatch(d, pool); }
            return;
        }
    }
    if (!c->want_read_for_write && (events & (EPOLLIN | EPOLLERR | EPOLLHUP)) != 0) {
        conn_read_rx(d, c);
    }
}

static void worker_cancel_ticket(firc_dot_t *d, uint64_t ticket)
{
    for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
        for (dot_req_t *r = p->wait_head; r != NULL; r = r->next) {
            if (r->ticket == ticket) { r->cancelled = true; }
        }
        for (dot_conn_t *c = p->conns; c != NULL; c = c->next) {
            for (size_t i = 0; i < FIRC_DOT_MAX_INFLIGHT; i++) {
                if (c->slots[i].active && c->slots[i].ticket == ticket) { c->slots[i].cancelled = true; }
            }
        }
    }
}

static void worker_process_cmds(firc_dot_t *d)
{
    uint64_t ev = 0;
    while (read(d->wake_efd, &ev, sizeof(ev)) > 0) {}

    pthread_mutex_lock(&d->mu);
    dot_cmd_t *head = d->cmd_head;
    d->cmd_head = NULL;
    d->cmd_tail = NULL;
    pthread_mutex_unlock(&d->mu);

    while (head != NULL) {
        dot_cmd_t *cmd = head;
        head = cmd->next;
        switch (cmd->kind) {
        case DOT_CMD_STOP:
            atomic_store_explicit(&d->stop, true, memory_order_release);
            free(cmd->q);
            break;
        case DOT_CMD_SET_URL:
            if (cmd->slot > 0 && cmd->slot < FIRC_DOT_SLOTS) {
                d->w_urls[cmd->slot].active = true;
                d->w_urls[cmd->slot].id = cmd->url_id;
                d->w_urls[cmd->slot].spec = cmd->spec;
            }
            break;
        case DOT_CMD_FORGET_URL:
            worker_drop_pools_by_url(d, cmd->url_id, FIRC_DOT_NET);
            if (cmd->slot > 0 && cmd->slot < FIRC_DOT_SLOTS && d->w_urls[cmd->slot].id == cmd->url_id) {
                d->w_urls[cmd->slot].active = false;
            }
            break;
        case DOT_CMD_FORGET_MARK:
            worker_drop_pools_by_mark(d, cmd->mark, FIRC_DOT_NET);
            break;
        case DOT_CMD_CANCEL:
            worker_cancel_ticket(d, cmd->ticket);
            break;
        case DOT_CMD_BOOT_DONE: {
            dot_boot_entry_t *b = worker_get_boot(d, cmd->host, false);
            if (b == NULL || b->boot_gen != cmd->boot_gen) { break; }
            b->resolving = false;
            b->valid = true;
            b->n_ips = cmd->boot_n;
            for (size_t i = 0; i < cmd->boot_n; i++) { b->ips[i] = cmd->boot_ips[i]; }
            uint32_t ttl_s = cmd->boot_n > 0 ? (cmd->boot_ttl_s > 0 ? cmd->boot_ttl_s : FIRC_DOT_BOOT_DEFAULT_TTL_S)
                                             : FIRC_DOT_BOOT_FAIL_TTL_S;
            b->expires_ms = dot_now_ms() + (uint64_t)ttl_s * 1000u;
            for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
                if (p->spec.literal_ip.len == 0 && strcasecmp(p->spec.host, cmd->host) == 0) {
                    p->needs_dispatch = true;
                }
            }
            break;
        }
        case DOT_CMD_QUERY: {
            dot_pool_t *pool = worker_find_pool(d, cmd->url_id, cmd->mark, true);
            if (pool == NULL) {
                worker_deliver(d, cmd->ticket, NULL, 0, FIRC_DOT_NET);
                free(cmd->q);
                break;
            }
            dot_req_t *r = calloc(1, sizeof(*r));
            if (r == NULL) {
                worker_deliver(d, cmd->ticket, NULL, 0, FIRC_DOT_NET);
                free(cmd->q);
                break;
            }
            r->ticket = cmd->ticket;
            r->deadline_ms = cmd->deadline_ms;
            r->mark = cmd->mark;
            r->url_id = cmd->url_id;
            r->q = cmd->q;
            r->q_len = cmd->q_len;
            cmd->q = NULL;
            pool_push_wait(pool, r);
            pool->needs_dispatch = true;
            break;
        }
        }
        free(cmd);
    }

    if (!atomic_load_explicit(&d->stop, memory_order_acquire)) {
        for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
            if (p->needs_dispatch) { pool_dispatch(d, p); }
        }
    }
    worker_reap_dead(d);
}

static int worker_sweep_and_timeout(firc_dot_t *d)
{
    uint64_t now = dot_now_ms();
    uint64_t next_wake = UINT64_MAX;

    for (dot_boot_entry_t *b = d->boots; b != NULL; b = b->next) {
        if (!b->resolving) { continue; }
        uint64_t boot_at = b->resolve_started_ms + FIRC_DOT_BOOT_TIMEOUT_MS;
        if (now >= boot_at) {
            boot_mark_failed(b, now);
            for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
                if (p->spec.literal_ip.len == 0 && strcasecmp(p->spec.host, b->host) == 0) {
                    p->needs_dispatch = true;
                }
            }
        } else if (boot_at < next_wake) {
            next_wake = boot_at;
        }
    }

    for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
        dot_req_t **rp = &p->wait_head;
        p->wait_tail = NULL;
        while (*rp != NULL) {
            dot_req_t *r = *rp;
            if (r->cancelled || now >= r->deadline_ms) {
                *rp = r->next;
                if (!r->cancelled && !pool_has_other_ticket(p, NULL, r->ticket)) {
                    worker_deliver(d, r->ticket, NULL, 0, FIRC_DOT_TIMEOUT);
                }
                dot_req_free_one(r);
                continue;
            }
            if (r->deadline_ms < next_wake) { next_wake = r->deadline_ms; }
            p->wait_tail = r;
            rp = &r->next;
        }

        dot_conn_t *c = p->conns;
        while (c != NULL) {
            dot_conn_t *next_c = c->next;
            for (size_t i = 0; i < FIRC_DOT_MAX_INFLIGHT; i++) {
                dot_inflight_t *sl = &c->slots[i];
                if (!sl->active) { continue; }
                if (now >= sl->deadline_ms) {
                    bool became_draining = !c->draining;
                    c->draining = true;
                    if (became_draining && p->wait_head != NULL) { p->needs_dispatch = true; }
                    if (!sl->cancelled && !sl->delivered && !pool_has_other_ticket(p, c, sl->ticket)) {
                        worker_deliver(d, sl->ticket, NULL, 0, FIRC_DOT_TIMEOUT);
                    }
                    free(sl->q);
                    sl->q = NULL;
                    sl->active = false;
                    c->n_inflight--;
                    continue;
                }
                if (sl->retry_at_ms != 0 && !sl->retried && !sl->cancelled && !sl->delivered && sl->q != NULL) {
                    if (now >= sl->retry_at_ms) {
                        sl->retried = true;
                        sl->retry_at_ms = 0;
                        dot_req_t *retry = calloc(1, sizeof(*retry));
                        if (retry != NULL) {
                            retry->ticket = sl->ticket;
                            retry->deadline_ms = sl->deadline_ms;
                            retry->avoid_conn_id = c->id;
                            retry->mark = p->mark;
                            retry->url_id = p->url_id;
                            retry->q = sl->q;
                            retry->q_len = sl->q_len;
                            retry->retried = true;
                            sl->q = NULL;
                            pool_push_wait(p, retry);
                            p->needs_dispatch = true;
                        }
                    } else if (sl->retry_at_ms < next_wake) {
                        next_wake = sl->retry_at_ms;
                    }
                }
                if (sl->deadline_ms < next_wake) { next_wake = sl->deadline_ms; }
            }

            if (c->state != DOT_CONN_READY) {
                if (now >= c->connect_deadline_ms) {
                    size_t next_idx = c->addr_idx + 1u;
                    bool try_next = !c->ever_ready;
                    conn_close(d, c, FIRC_DOT_TIMEOUT, false);
                    if (p->wait_head != NULL && pool_active_conns(p) == 0) {
                        if (try_next) {
                            pool_try_connect_from(d, p, next_idx);
                        } else {
                            pool_fail_all_waiters(d, p, FIRC_DOT_TIMEOUT);
                        }
                    }
                } else if (c->connect_deadline_ms < next_wake) {
                    next_wake = c->connect_deadline_ms;
                }
            } else if (c->draining) {
                if (c->n_inflight == 0) {
                    conn_close(d, c, FIRC_DOT_NET, false);
                    if (p->wait_head != NULL) { p->needs_dispatch = true; }
                }
            } else if (c->n_inflight == 0 && c->tx_len == c->tx_off) {
                uint64_t idle_at = c->last_io_ms + FIRC_DOT_IDLE_MS;
                if (now >= idle_at) {
                    conn_close(d, c, FIRC_DOT_NET, false);
                } else if (idle_at < next_wake) {
                    next_wake = idle_at;
                }
            }
            c = next_c;
        }
    }

    for (dot_pool_t *p = d->pools; p != NULL; p = p->next) {
        if (p->needs_dispatch) {
            pool_dispatch(d, p);
            for (dot_req_t *r = p->wait_head; r != NULL; r = r->next) {
                if (!r->cancelled && r->deadline_ms < next_wake) { next_wake = r->deadline_ms; }
            }
            for (dot_conn_t *c = p->conns; c != NULL; c = c->next) {
                if (c->closing) { continue; }
                if (c->state != DOT_CONN_READY && c->connect_deadline_ms < next_wake) {
                    next_wake = c->connect_deadline_ms;
                }
                for (size_t i = 0; i < FIRC_DOT_MAX_INFLIGHT; i++) {
                    dot_inflight_t *sl = &c->slots[i];
                    if (!sl->active) { continue; }
                    if (sl->retry_at_ms != 0 && !sl->retried && !sl->cancelled && !sl->delivered &&
                        sl->retry_at_ms < next_wake) {
                        next_wake = sl->retry_at_ms;
                    }
                    if (sl->deadline_ms < next_wake) { next_wake = sl->deadline_ms; }
                }
            }
        }
    }

    worker_reap_dead(d);

    if (next_wake == UINT64_MAX) { return -1; }
    uint64_t diff = next_wake > now ? next_wake - now : 0u;
    return diff > 60000u ? 60000 : (int)diff;
}

static void *dot_worker(void *arg)
{
    firc_dot_t *d = arg;
    struct epoll_event evs[FIRC_DOT_EPOLL_MAX];

    while (!atomic_load_explicit(&d->stop, memory_order_acquire)) {
        worker_process_cmds(d);
        if (atomic_load_explicit(&d->stop, memory_order_acquire)) { break; }
        int timeout_ms = worker_sweep_and_timeout(d);
        int n = epoll_wait(d->epfd, evs, FIRC_DOT_EPOLL_MAX, timeout_ms);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            break;
        }
        for (int i = 0; i < n; i++) {
            uint64_t cid = evs[i].data.u64;
            if (cid == 0) { continue; }
            dot_conn_t *c = worker_find_conn_by_id(d, cid);
            if (c != NULL) { conn_on_event(d, c, evs[i].events); }
        }
        worker_reap_dead(d);
    }

    while (d->pools != NULL) {
        dot_pool_t *p = d->pools;
        d->pools = p->next;
        pool_destroy(d, p, FIRC_DOT_NET);
    }
    while (d->boots != NULL) {
        dot_boot_entry_t *b = d->boots;
        d->boots = b->next;
        free(b);
    }
    worker_reap_dead(d);
    return NULL;
}

static int on_new_session(SSL *ssl, SSL_SESSION *sess)
{
    dot_pool_t *pool = SSL_get_app_data(ssl);
    if (pool == NULL || !SSL_SESSION_is_resumable(sess)) { return 0; }
    SSL_SESSION *copy = SSL_SESSION_dup(sess);
    if (copy == NULL) { return 0; }
    if (pool->sess != NULL) { SSL_SESSION_free(pool->sess); }
    pool->sess = copy;
    return 0;
}

static SSL_CTX *dot_build_ssl_ctx(const char *ca_file)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) { return NULL; }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(ctx, 8);
    SSL_CTX_set_mode(ctx,
                     SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(ctx, on_new_session);

    static const unsigned char k_alpn_dot[] = {3, 'd', 'o', 't'};
    (void)SSL_CTX_set_alpn_protos(ctx, k_alpn_dot, sizeof(k_alpn_dot));

    if (ca_file != NULL) {
        if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
            SSL_CTX_free(ctx);
            return NULL;
        }
    } else {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    return ctx;
}

static bool dot_ensure_started(firc_dot_t *d)
{
    if (d == NULL) { return false; }
    if (d->started) { return true; }

    SSL_CTX *ctx = dot_build_ssl_ctx(d->ca_file);
    if (ctx == NULL) {
        FIRC_WARN("DoT: failed to initialize OpenSSL context");
        return false;
    }
    int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (efd < 0 || epfd < 0) {
        if (efd >= 0) { close(efd); }
        if (epfd >= 0) { close(epfd); }
        SSL_CTX_free(ctx);
        return false;
    }
    struct epoll_event ev = {0};
    ev.events = EPOLLIN;
    ev.data.u64 = 0;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, efd, &ev) != 0) {
        close(efd);
        close(epfd);
        SSL_CTX_free(ctx);
        return false;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    (void)pthread_attr_setstacksize(&attr, FIRC_DOT_WORKER_STACK);
    d->ctx = ctx;
    d->wake_efd = efd;
    d->epfd = epfd;
    atomic_store_explicit(&d->stop, false, memory_order_release);
    int rc = pthread_create(&d->thr, &attr, dot_worker, d);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(efd);
        close(epfd);
        SSL_CTX_free(ctx);
        d->wake_efd = -1;
        d->epfd = -1;
        d->ctx = NULL;
        return false;
    }
    d->started = true;
    return true;
}

firc_dot_t *firc_dot_new(firc_loop_t *loop)
{
    firc_dot_t *d = firc_pages_new(1, sizeof(*d));
    if (d == NULL) { return NULL; }
    dot_token_t *tok = calloc(1, sizeof(*tok));
    if (tok == NULL) {
        firc_pages_free(d);
        return NULL;
    }
    atomic_init(&tok->d, d);
    atomic_init(&tok->refs, 1u);
    d->token = tok;
    d->loop = loop;
    d->wake_efd = -1;
    d->epfd = -1;
    atomic_init(&d->stop, false);
    pthread_mutex_init(&d->mu, NULL);
    return d;
}

void firc_dot_free(firc_dot_t *d)
{
    if (d == NULL) { return; }
    if (d->started) {
        atomic_store_explicit(&d->stop, true, memory_order_release);
        dot_wake(d);
        pthread_join(d->thr, NULL);
        d->started = false;
    }
    if (d->token != NULL) {
        atomic_store_explicit(&d->token->d, NULL, memory_order_release);
        token_release(d->token);
        d->token = NULL;
    }
    pthread_mutex_lock(&d->mu);
    dot_cmd_t *cmd = d->cmd_head;
    d->cmd_head = NULL;
    d->cmd_tail = NULL;
    pthread_mutex_unlock(&d->mu);
    while (cmd != NULL) {
        dot_cmd_t *next = cmd->next;
        free(cmd->q);
        free(cmd);
        cmd = next;
    }
    if (d->epfd >= 0) {
        close(d->epfd);
        d->epfd = -1;
    }
    if (d->wake_efd >= 0) {
        close(d->wake_efd);
        d->wake_efd = -1;
    }
    if (d->ctx != NULL) {
        SSL_CTX_free(d->ctx);
        d->ctx = NULL;
    }
    free(d->tickets);
    free(d->ca_file);
    pthread_mutex_destroy(&d->mu);
    firc_pages_free(d);
}

firc_err_t firc_dot_set_ca_file(firc_dot_t *d, const char *path)
{
    if (d == NULL) { return FIRC_ERR_INVAL; }
    char *copy = NULL;
    if (path != NULL) {
        copy = strdup(path);
        if (copy == NULL) { return FIRC_ERR_NOMEM; }
    }
    free(d->ca_file);
    d->ca_file = copy;
    return FIRC_OK;
}

void firc_dot_set_resolver(firc_dot_t *d, firc_dot_resolve_fn fn, void *ud)
{
    if (d == NULL) { return; }
    d->resolve_fn = fn;
    d->resolve_ud = ud;
}

void firc_dot_set_sock_ops(firc_dot_t *d, const firc_dot_sock_ops_t *ops)
{
    if (d == NULL) { return; }
    pthread_mutex_lock(&d->mu);
    if (ops != NULL) {
        d->sock_ops = *ops;
        d->has_sock_ops = true;
    } else {
        memset(&d->sock_ops, 0, sizeof(d->sock_ops));
        d->has_sock_ops = false;
    }
    pthread_mutex_unlock(&d->mu);
}

void firc_dot_intern_begin(firc_dot_t *d)
{
    if (d == NULL) { return; }
    for (size_t i = 1; i < FIRC_DOT_SLOTS; i++) { d->urls[i].seen = false; }
}

void firc_dot_intern_keep(firc_dot_t *d, const char *url)
{
    if (d == NULL || url == NULL) { return; }
    for (size_t i = 1; i < FIRC_DOT_SLOTS; i++) {
        if (d->urls[i].active && strcmp(d->urls[i].url, url) == 0) {
            d->urls[i].seen = true;
            return;
        }
    }
}

void firc_dot_intern_end(firc_dot_t *d)
{
    if (d == NULL) { return; }
    for (size_t i = 1; i < FIRC_DOT_SLOTS; i++) {
        if (d->urls[i].active && !d->urls[i].seen) {
            uint16_t old_id = d->urls[i].id;
            d->urls[i].active = false;
            d->urls[i].id = 0;
            if (d->started) {
                dot_cmd_t *cmd = calloc(1, sizeof(*cmd));
                if (cmd != NULL) {
                    cmd->kind = DOT_CMD_FORGET_URL;
                    cmd->slot = (uint16_t)i;
                    cmd->url_id = old_id;
                    dot_enqueue_cmd(d, cmd);
                }
            }
        }
    }
}

uint16_t firc_dot_intern(firc_dot_t *d, const char *url)
{
    if (d == NULL || url == NULL) { return 0; }
    firc_dot_spec_t spec;
    if (!firc_resolver_dot_parse(url, &spec)) { return 0; }
    size_t ulen = strlen(url);

    for (size_t i = 1; i < FIRC_DOT_SLOTS; i++) {
        if (d->urls[i].active && strcmp(d->urls[i].url, url) == 0) {
            d->urls[i].seen = true;
            return d->urls[i].id;
        }
    }

    size_t free_idx = 0;
    for (size_t i = 1; i < FIRC_DOT_SLOTS; i++) {
        if (!d->urls[i].active) {
            free_idx = i;
            break;
        }
    }
    if (free_idx == 0) {
        for (size_t i = 1; i < FIRC_DOT_SLOTS; i++) {
            if (!d->urls[i].seen) {
                free_idx = i;
                break;
            }
        }
    }
    if (free_idx == 0) { return 0; }
    if (!dot_ensure_started(d)) { return 0; }

    dot_url_slot_t *s = &d->urls[free_idx];
    uint16_t old_id = s->active ? s->id : 0u;
    if (old_id != 0) {
        dot_cmd_t *forget = calloc(1, sizeof(*forget));
        if (forget != NULL) {
            forget->kind = DOT_CMD_FORGET_URL;
            forget->slot = (uint16_t)free_idx;
            forget->url_id = old_id;
            dot_enqueue_cmd(d, forget);
        }
    }

    s->gen = (uint16_t)((s->gen + 1u) & 0x3ffu);
    s->id = (uint16_t)((s->gen << 6) | (uint16_t)free_idx);
    s->active = true;
    s->seen = true;
    memcpy(s->url, url, ulen + 1u);
    s->spec = spec;

    dot_cmd_t *set = calloc(1, sizeof(*set));
    if (set == NULL) {
        s->active = false;
        s->id = 0;
        return 0;
    }
    set->kind = DOT_CMD_SET_URL;
    set->slot = (uint16_t)free_idx;
    set->url_id = s->id;
    set->spec = spec;
    dot_enqueue_cmd(d, set);
    return s->id;
}

const char *firc_dot_url(const firc_dot_t *d, uint16_t url_id)
{
    if (d == NULL || url_id == 0) { return NULL; }
    size_t idx = url_slot_index(url_id);
    if (idx == 0 || idx >= FIRC_DOT_SLOTS) { return NULL; }
    if (!d->urls[idx].active || d->urls[idx].id != url_id) { return NULL; }
    return d->urls[idx].url;
}

firc_err_t firc_dot_query(firc_dot_t *d, uint16_t url_id, uint32_t mark, const uint8_t *q, size_t len,
                          uint32_t timeout_ms, firc_dot_done_fn fn, void *fn_ud, uint64_t *ticket)
{
    if (d == NULL || q == NULL || len < FIRC_DNS_HEADER_LEN || len > FIRC_DNS_MAX_MSG || fn == NULL ||
        ticket == NULL) {
        return FIRC_ERR_INVAL;
    }
    size_t idx = url_slot_index(url_id);
    if (idx == 0 || idx >= FIRC_DOT_SLOTS || !d->urls[idx].active || d->urls[idx].id != url_id) {
        return FIRC_ERR_NOENT;
    }
    if (!dot_ensure_started(d)) { return FIRC_ERR_IO; }

    if (d->n_tickets == d->cap_tickets) {
        size_t ncap = d->cap_tickets ? d->cap_tickets * 2u : 16u;
        dot_ticket_t *nt = realloc(d->tickets, ncap * sizeof(*nt));
        if (nt == NULL) { return FIRC_ERR_NOMEM; }
        d->tickets = nt;
        d->cap_tickets = ncap;
    }

    dot_cmd_t *cmd = calloc(1, sizeof(*cmd));
    uint8_t *qcopy = cmd != NULL ? malloc(len) : NULL;
    if (qcopy == NULL) {
        free(cmd);
        return FIRC_ERR_NOMEM;
    }
    memcpy(qcopy, q, len);

    uint64_t tid = ++d->next_ticket;
    if (tid == 0) { tid = ++d->next_ticket; }
    d->tickets[d->n_tickets++] = (dot_ticket_t){.id = tid, .fn = fn, .ud = fn_ud};
    *ticket = tid;

    uint32_t to = timeout_ms > 0 ? timeout_ms : FIRC_DOT_DEFAULT_TIMEOUT_MS;
    cmd->kind = DOT_CMD_QUERY;
    cmd->ticket = tid;
    cmd->deadline_ms = dot_now_ms() + to;
    cmd->mark = mark;
    cmd->url_id = url_id;
    cmd->q = qcopy;
    cmd->q_len = len;
    dot_enqueue_cmd(d, cmd);
    return FIRC_OK;
}

void firc_dot_cancel(firc_dot_t *d, uint64_t ticket)
{
    if (d == NULL || ticket == 0) { return; }
    for (size_t i = 0; i < d->n_tickets; i++) {
        if (d->tickets[i].id == ticket) {
            d->tickets[i] = d->tickets[--d->n_tickets];
            break;
        }
    }
    if (!d->started) { return; }
    dot_cmd_t *cmd = calloc(1, sizeof(*cmd));
    if (cmd == NULL) { return; }
    cmd->kind = DOT_CMD_CANCEL;
    cmd->ticket = ticket;
    dot_enqueue_cmd(d, cmd);
}

void firc_dot_forget_mark(firc_dot_t *d, uint32_t mark)
{
    if (d == NULL || !d->started) { return; }
    dot_cmd_t *cmd = calloc(1, sizeof(*cmd));
    if (cmd == NULL) { return; }
    cmd->kind = DOT_CMD_FORGET_MARK;
    cmd->mark = mark;
    dot_enqueue_cmd(d, cmd);
}

bool firc_dot_is_started(const firc_dot_t *d)
{
    return d != NULL && d->started;
}

static firc_err_t ops_query(void *ud, uint16_t url_id, uint32_t mark, const uint8_t *q, size_t len,
                            uint32_t timeout_ms, firc_dot_done_fn fn, void *fn_ud, uint64_t *ticket)
{
    return firc_dot_query(ud, url_id, mark, q, len, timeout_ms, fn, fn_ud, ticket);
}

static void ops_cancel(void *ud, uint64_t ticket)
{
    firc_dot_cancel(ud, ticket);
}

firc_dot_ops_t firc_dot_ops(firc_dot_t *d)
{
    return (firc_dot_ops_t){.query = ops_query, .cancel = ops_cancel, .ud = d};
}
