#ifndef FIRC_DOT_H
#define FIRC_DOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/fakeip_addr.h"
#include "firc/loop.h"
#include "firc/resolver_addr.h"

typedef struct firc_dot firc_dot_t;

typedef enum firc_dot_status {
    FIRC_DOT_OK = 0,
    FIRC_DOT_TIMEOUT,
    FIRC_DOT_NET,
    FIRC_DOT_MARK_REFUSED,
} firc_dot_status_t;

typedef void (*firc_dot_done_fn)(void *ud, const uint8_t *resp, size_t len, firc_dot_status_t st);

typedef struct firc_dot_ops {
    firc_err_t (*query)(void *ud, uint16_t url_id, uint32_t mark, const uint8_t *q, size_t len,
                        uint32_t timeout_ms, firc_dot_done_fn fn, void *fn_ud, uint64_t *ticket);
    void (*cancel)(void *ud, uint64_t ticket);
    void *ud;
} firc_dot_ops_t;

typedef void (*firc_dot_resolve_done_fn)(void *ud, const firc_ip_t *ips, size_t n_ips, uint32_t ttl_s);
typedef bool (*firc_dot_resolve_fn)(void *ud, const char *host, firc_dot_resolve_done_fn done, void *done_ud);

typedef struct firc_dot_sock_ops {
    int (*open)(void *ud, int family, int type);
    int (*set_mark)(void *ud, int fd, uint32_t mark);
    void *ud;
} firc_dot_sock_ops_t;

/* Allocates a lightweight handle; spawns no worker thread and creates no SSL_CTX until first tls:// intern. */
firc_dot_t *firc_dot_new(firc_loop_t *loop);

/* Stops the worker (if started) and frees all connections, cached sessions, and OpenSSL context. */
void firc_dot_free(firc_dot_t *d);

/* Optional CA bundle path override (must be set before the worker initializes SSL_CTX). */
firc_err_t firc_dot_set_ca_file(firc_dot_t *d, const char *path);

/* Sets the non-blocking loop-thread bootstrap DNS resolver for hostname tls:// entries. */
void firc_dot_set_resolver(firc_dot_t *d, firc_dot_resolve_fn fn, void *ud);

/* Sets socket open/mark hooks for tests; NULL restores real POSIX sockets. */
void firc_dot_set_sock_ops(firc_dot_t *d, const firc_dot_sock_ops_t *ops);

void firc_dot_intern_begin(firc_dot_t *d);
void firc_dot_intern_keep(firc_dot_t *d, const char *url);
void firc_dot_intern_end(firc_dot_t *d);
uint16_t firc_dot_intern(firc_dot_t *d, const char *url);
const char *firc_dot_url(const firc_dot_t *d, uint16_t url_id);

firc_err_t firc_dot_query(firc_dot_t *d, uint16_t url_id, uint32_t mark, const uint8_t *q, size_t len,
                          uint32_t timeout_ms, firc_dot_done_fn fn, void *fn_ud, uint64_t *ticket);
void firc_dot_cancel(firc_dot_t *d, uint64_t ticket);
void firc_dot_forget_mark(firc_dot_t *d, uint32_t mark);

bool firc_dot_is_started(const firc_dot_t *d);

firc_dot_ops_t firc_dot_ops(firc_dot_t *d);

#endif /* FIRC_DOT_H */
