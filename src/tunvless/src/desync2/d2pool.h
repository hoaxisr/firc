#ifndef TUNVLESS_DESYNC2_D2POOL_H
#define TUNVLESS_DESYNC2_D2POOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "desync2/d2.h"

/*
 * Explicit, caller-owned bounded first-flight pool and accounting (PR-4/5 S2).
 *
 * There are no global malloc hooks, no hidden allocation and no global state:
 * the process arena is a caller-provided fixed buffer of at most D2_POOL_BYTES
 * (test overrides pass a smaller buffer).  Every allocation is accounted with
 * its in-arena block header; pool used bytes count the complete aligned block
 * (header + payload) and therefore never exceed the arena capacity.  Quota
 * used bytes count the requested payload bytes of blocks owned by that quota.
 * No allocation is permitted after commit/relay.
 *
 * The pool is single-threaded per its owner context (the caller serializes
 * access or uses separate contexts; no 64-bit atomics/libatomic dependency).
 */

struct d2_pool_block;

typedef struct d2_pool {
    uint8_t *arena;            /* original caller-owned buffer (not freed) */
    uint8_t *base;             /* aligned start inside arena */
    uint8_t *bump;             /* first unused aligned byte after placed blocks */
    uint8_t *end;
    size_t capacity;           /* aligned usable bytes <= D2_POOL_BYTES */
    size_t used_bytes;         /* sum of busy block_size (header+payload aligned) */
    size_t peak_bytes;
    struct d2_pool_block *head;
    struct d2_pool_block *tail;
    uint32_t live_blocks;
    uint32_t max_live_blocks;
    uint64_t alloc_calls;      /* successful block allocations */
    uint64_t alloc_failures;
    uint64_t release_calls;    /* successful block releases */
    uint64_t release_rejects;
    uint32_t magic;
} d2_pool_t;

typedef struct d2_pool_stats {
    size_t capacity;
    size_t used_bytes;
    size_t peak_bytes;
    size_t free_bytes;
    uint32_t live_blocks;
    uint32_t max_live_blocks;
    uint64_t alloc_calls;
    uint64_t alloc_failures;
    uint64_t release_calls;
    uint64_t release_rejects;
} d2_pool_stats_t;

typedef struct d2_quota d2_quota_t;

typedef struct d2_quota_stats {
    size_t limit;
    size_t used_bytes;
    size_t peak_bytes;
    uint64_t alloc_calls;
    uint64_t alloc_failures;
    uint64_t release_calls;
    uint64_t release_rejects;
    uint64_t grow_calls;
    uint64_t grow_failures;
} d2_quota_stats_t;

struct d2_quota {
    d2_pool_t *pool;
    size_t limit;
    size_t used_bytes;
    size_t peak_bytes;
    uint64_t alloc_calls;
    uint64_t alloc_failures;
    uint64_t release_calls;
    uint64_t release_rejects;
    uint64_t grow_calls;
    uint64_t grow_failures;
};

/* Initialize an empty pool over caller-owned arena; bytes in 1..D2_POOL_BYTES. */
int d2_pool_init(d2_pool_t *pool, void *arena, size_t bytes);
void d2_pool_destroy(d2_pool_t *pool);
bool d2_pool_get_stats(const d2_pool_t *pool, d2_pool_stats_t *out);
size_t d2_pool_free_bytes(const d2_pool_t *pool);

/* Raw pool allocation (not owned by a quota); exact same-pointer release. */
void *d2_pool_alloc(d2_pool_t *pool, size_t bytes);
bool d2_pool_release(d2_pool_t *pool, void *ptr);

/* Per-attempt quota charged atomically with the pool allocation. */
void d2_quota_init(d2_quota_t *q, d2_pool_t *pool, size_t limit);
void *d2_quota_alloc(d2_quota_t *q, size_t bytes);
bool d2_quota_release(d2_quota_t *q, void *ptr);
void *d2_quota_grow(d2_quota_t *q, void *old_ptr, size_t new_bytes, size_t copy_bytes);
bool d2_quota_get_stats(const d2_quota_t *q, d2_quota_stats_t *out);

/*
 * Raw lease/fd counters (PR-5 uses the primitives; PR-4 core only accounts
 * them).  A lease token stays active until released exactly once; double or
 * foreign releases are rejected without underflow.
 */
typedef struct d2_lease_ledger {
    size_t bytes_limit;
    size_t leases_limit;
    uint32_t fds_limit;
    size_t bytes_used;
    size_t peak_bytes;
    uint32_t leases_used;
    uint32_t peak_leases;
    uint32_t fds_used;
    uint32_t peak_fds;
    uint32_t next_lease_id;
    uint32_t next_fd_id;
    uint64_t lease_acquires;
    uint64_t lease_acquire_failures;
    uint64_t lease_releases;
    uint64_t lease_release_rejects;
    uint64_t fd_acquires;
    uint64_t fd_acquire_failures;
    uint64_t fd_releases;
    uint64_t fd_release_rejects;
} d2_lease_ledger_t;

typedef struct d2_raw_lease {
    d2_lease_ledger_t *owner;
    size_t bytes;
    uint32_t id;
    bool active;
} d2_raw_lease_t;

typedef struct d2_raw_fd_token {
    d2_lease_ledger_t *owner;
    uint32_t id;
    bool active;
} d2_raw_fd_token_t;

void d2_lease_ledger_init(d2_lease_ledger_t *ledger);
bool d2_lease_acquire(d2_lease_ledger_t *ledger, size_t bytes, d2_raw_lease_t *token);
bool d2_lease_release(d2_lease_ledger_t *ledger, d2_raw_lease_t *token);
bool d2_fd_quota_acquire(d2_lease_ledger_t *ledger, d2_raw_fd_token_t *token);
bool d2_fd_quota_release(d2_lease_ledger_t *ledger, d2_raw_fd_token_t *token);

#endif /* TUNVLESS_DESYNC2_D2POOL_H */
