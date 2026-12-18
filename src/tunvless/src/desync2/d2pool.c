#include "desync2/d2pool.h"

#include <stddef.h>
#include <string.h>

#define D2_POOL_MAGIC 0x4432504Cu /* "D2PL" */
#define D2_BLOCK_MAGIC 0x4432424Cu /* "D2BL" */
#define D2_POOL_ALIGN ((size_t)_Alignof(max_align_t))

typedef struct d2_pool_block {
    struct d2_pool_block *prev;
    struct d2_pool_block *next;
    size_t block_size;   /* total aligned bytes including this header */
    size_t payload_size; /* requested payload bytes (quota accounting) */
    d2_quota_t *quota;   /* NULL for raw pool blocks */
    uint32_t used;
    uint32_t magic;
} d2_pool_block_t;

static bool align_up(size_t v, size_t *out) {
    size_t a = D2_POOL_ALIGN;
    if (v > SIZE_MAX - (a - 1u)) { return false; }
    *out = (v + (a - 1u)) & ~(a - 1u);
    return true;
}

static bool ptr_align_up(uint8_t *p, size_t *delta, uint8_t **out) {
    uintptr_t v = (uintptr_t)p;
    size_t a = D2_POOL_ALIGN;
    size_t rem = (size_t)(v % a);
    size_t add = rem == 0 ? 0 : a - rem;
    if (p > (uint8_t *)(UINTPTR_MAX - add)) { return false; }
    *delta = add;
    *out = p + add;
    return true;
}

static size_t block_header_size(void) {
    size_t hs = 0;
    (void)align_up(sizeof(d2_pool_block_t), &hs);
    return hs;
}

static size_t block_total_for(size_t bytes) {
    size_t hdr = block_header_size();
    size_t total = 0;
    if (bytes > SIZE_MAX - hdr) { return 0; }
    if (!align_up(hdr + bytes, &total)) { return 0; }
    return total;
}

static void *block_payload(d2_pool_block_t *b) {
    return (uint8_t *)b + block_header_size();
}

static bool pool_ok(const d2_pool_t *pool) {
    return pool != NULL && pool->magic == D2_POOL_MAGIC && pool->base != NULL;
}

static d2_pool_block_t *new_block_at(uint8_t *at, size_t total, d2_pool_block_t *prev,
                                     d2_pool_block_t *next) {
    d2_pool_block_t *b = (d2_pool_block_t *)(void *)at;
    b->prev = prev;
    b->next = next;
    b->block_size = total;
    b->payload_size = 0;
    b->quota = NULL;
    b->used = 0;
    b->magic = D2_BLOCK_MAGIC;
    return b;
}

/* Allocate a pool block, recording counters but not touching quota fields. */
static d2_pool_block_t *pool_alloc_block(d2_pool_t *pool, size_t bytes, d2_quota_t *quota) {
    if (!pool_ok(pool) || bytes == 0) {
        if (pool_ok(pool)) { pool->alloc_failures++; }
        return NULL;
    }
    size_t hdr = block_header_size();
    size_t total = block_total_for(bytes);
    if (total == 0 || total > pool->capacity) {
        pool->alloc_failures++;
        return NULL;
    }
    /* First fit over the free list. */
    for (d2_pool_block_t *b = pool->head; b != NULL; b = b->next) {
        if (b->used != 0) { continue; }
        if (b->block_size < total) { continue; }
        size_t rem = b->block_size - total;
        if (rem >= hdr) {
            /* Split: b keeps the requested size, a new free block takes the rest. */
            d2_pool_block_t *nb = new_block_at((uint8_t *)b + total, rem, b, b->next);
            if (b->next != NULL) {
                b->next->prev = nb;
            } else {
                pool->tail = nb;
            }
            b->next = nb;
            b->block_size = total;
        }
        b->used = 1;
        b->payload_size = bytes;
        b->quota = quota;
        pool->used_bytes += b->block_size;
        if (pool->used_bytes > pool->peak_bytes) { pool->peak_bytes = pool->used_bytes; }
        pool->live_blocks++;
        if (pool->live_blocks > pool->max_live_blocks) {
            pool->max_live_blocks = pool->live_blocks;
        }
        pool->alloc_calls++;
        return b;
    }
    /* Carve from the untouched bump region. */
    uint8_t *bump = pool->bump;
    if (bump == NULL || (size_t)(pool->end - bump) < total) {
        pool->alloc_failures++;
        return NULL;
    }
    d2_pool_block_t *b = new_block_at(bump, total, pool->tail, NULL);
    if (pool->tail != NULL) {
        pool->tail->next = b;
    } else {
        pool->head = b;
    }
    pool->tail = b;
    pool->bump = bump + total;
    b->used = 1;
    b->payload_size = bytes;
    b->quota = quota;
    pool->used_bytes += total;
    if (pool->used_bytes > pool->peak_bytes) { pool->peak_bytes = pool->used_bytes; }
    pool->live_blocks++;
    if (pool->live_blocks > pool->max_live_blocks) { pool->max_live_blocks = pool->live_blocks; }
    pool->alloc_calls++;
    return b;
}

/* Release a block from pool accounting without touching quota accounting. */
static void pool_release_block(d2_pool_t *pool, d2_pool_block_t *b) {
    pool->used_bytes -= b->block_size;
    pool->live_blocks--;
    pool->release_calls++;
    b->used = 0;
    b->payload_size = 0;
    b->quota = NULL;
    /* Coalesce with free neighbours (blocks are physically contiguous in arena). */
    if (b->next != NULL && b->next->used == 0 &&
        (uint8_t *)b + b->block_size == (uint8_t *)b->next) {
        d2_pool_block_t *nb = b->next;
        if (nb->next != NULL) {
            nb->next->prev = b;
        } else {
            pool->tail = b;
        }
        b->next = nb->next;
        b->block_size += nb->block_size;
        nb->magic = 0;
    }
    if (b->prev != NULL && b->prev->used == 0 &&
        (uint8_t *)b->prev + b->prev->block_size == (uint8_t *)b) {
        d2_pool_block_t *pb = b->prev;
        if (b->next != NULL) {
            b->next->prev = pb;
        } else {
            pool->tail = pb;
        }
        pb->next = b->next;
        pb->block_size += b->block_size;
        b->magic = 0;
        b = pb;
    }
    /* Reclaim a trailing free block back into the untouched bump region so a
     * fully released pool can serve one allocation of the entire capacity. */
    if (pool->bump != NULL && (uint8_t *)b + b->block_size == pool->bump) {
        if (b->prev != NULL) {
            b->prev->next = NULL;
        } else {
            pool->head = NULL;
        }
        pool->tail = b->prev;
        pool->bump = (uint8_t *)b;
        b->magic = 0;
    }
}

static bool pool_find_block(d2_pool_t *pool, void *ptr, d2_pool_block_t **out) {
    if (!pool_ok(pool) || ptr == NULL) { return false; }
    const uint8_t *p = (const uint8_t *)ptr;
    if (p < pool->base || p >= pool->end) { return false; }
    if (((size_t)(p - pool->base) % D2_POOL_ALIGN) != 0) { return false; }
    for (d2_pool_block_t *b = pool->head; b != NULL; b = b->next) {
        if (b->used != 0 && b->magic == D2_BLOCK_MAGIC &&
            block_payload(b) == (void *)ptr) {
            *out = b;
            return true;
        }
    }
    return false;
}

int d2_pool_init(d2_pool_t *pool, void *arena, size_t bytes) {
    if (pool == NULL) { return D2_ERR_INVAL; }
    memset(pool, 0, sizeof *pool);
    if (arena == NULL || bytes == 0 || bytes > D2_POOL_BYTES) { return D2_ERR_INVAL; }
    uint8_t *aligned = NULL;
    size_t delta = 0;
    if (!ptr_align_up((uint8_t *)arena, &delta, &aligned)) { return D2_ERR_INVAL; }
    if (delta >= bytes) { return D2_ERR_INVAL; }
    /* Largest aligned size that still fits inside the caller's arena. */
    size_t capacity = (bytes - delta) & ~(D2_POOL_ALIGN - 1u);
    if (capacity < block_header_size() + D2_POOL_ALIGN) { return D2_ERR_INVAL; }
    pool->arena = (uint8_t *)arena;
    pool->base = aligned;
    pool->bump = aligned;
    pool->end = aligned + capacity;
    pool->capacity = capacity;
    pool->head = NULL;
    pool->tail = NULL;
    pool->magic = D2_POOL_MAGIC;
    return D2_OK;
}

void d2_pool_destroy(d2_pool_t *pool) {
    if (pool == NULL) { return; }
    memset(pool, 0, sizeof *pool);
}

bool d2_pool_get_stats(const d2_pool_t *pool, d2_pool_stats_t *out) {
    if (!pool_ok(pool) || out == NULL) { return false; }
    out->capacity = pool->capacity;
    out->used_bytes = pool->used_bytes;
    out->peak_bytes = pool->peak_bytes;
    out->free_bytes = pool->capacity - pool->used_bytes;
    out->live_blocks = pool->live_blocks;
    out->max_live_blocks = pool->max_live_blocks;
    out->alloc_calls = pool->alloc_calls;
    out->alloc_failures = pool->alloc_failures;
    out->release_calls = pool->release_calls;
    out->release_rejects = pool->release_rejects;
    return true;
}

size_t d2_pool_free_bytes(const d2_pool_t *pool) {
    if (!pool_ok(pool)) { return 0; }
    return pool->capacity - pool->used_bytes;
}

void *d2_pool_alloc(d2_pool_t *pool, size_t bytes) {
    d2_pool_block_t *b = pool_alloc_block(pool, bytes, NULL);
    return b != NULL ? block_payload(b) : NULL;
}

bool d2_pool_release(d2_pool_t *pool, void *ptr) {
    d2_pool_block_t *b = NULL;
    if (!pool_find_block(pool, ptr, &b) || b->quota != NULL) {
        if (pool_ok(pool)) { pool->release_rejects++; }
        return false;
    }
    pool_release_block(pool, b);
    return true;
}

void d2_quota_init(d2_quota_t *q, d2_pool_t *pool, size_t limit) {
    if (q == NULL) { return; }
    memset(q, 0, sizeof *q);
    q->pool = pool;
    q->limit = limit;
}

void *d2_quota_alloc(d2_quota_t *q, size_t bytes) {
    if (q == NULL || q->pool == NULL || bytes == 0) {
        if (q != NULL) { q->alloc_failures++; }
        return NULL;
    }
    if (bytes > q->limit || q->used_bytes > q->limit - bytes) {
        q->alloc_failures++;
        return NULL;
    }
    d2_quota_t *self = q;
    d2_pool_block_t *b = pool_alloc_block(self->pool, bytes, self);
    if (b == NULL) {
        q->alloc_failures++;
        return NULL;
    }
    q->used_bytes += bytes;
    if (q->used_bytes > q->peak_bytes) { q->peak_bytes = q->used_bytes; }
    q->alloc_calls++;
    return block_payload(b);
}

bool d2_quota_release(d2_quota_t *q, void *ptr) {
    d2_pool_block_t *b = NULL;
    if (q == NULL || q->pool == NULL || !pool_find_block(q->pool, ptr, &b) ||
        b->quota != q) {
        if (q != NULL) { q->release_rejects++; }
        return false;
    }
    size_t bytes = b->payload_size;
    pool_release_block(q->pool, b);
    q->used_bytes -= bytes;
    q->release_calls++;
    return true;
}

void *d2_quota_grow(d2_quota_t *q, void *old_ptr, size_t new_bytes, size_t copy_bytes) {
    if (q == NULL || q->pool == NULL || new_bytes == 0) {
        if (q != NULL) { q->grow_failures++; }
        return NULL;
    }
    if (old_ptr == NULL) {
        void *p = d2_quota_alloc(q, new_bytes);
        if (p == NULL) {
            q->grow_failures++;
            return NULL;
        }
        q->grow_calls++;
        return p;
    }
    d2_pool_block_t *ob = NULL;
    if (!pool_find_block(q->pool, old_ptr, &ob) || ob->quota != q) {
        q->grow_failures++;
        return NULL;
    }
    size_t old_bytes = ob->payload_size;
    if (new_bytes < old_bytes) {
        q->grow_failures++;
        return NULL;
    }
    size_t delta = new_bytes - old_bytes;
    if (new_bytes > q->limit || q->used_bytes > q->limit - delta) {
        q->grow_failures++;
        return NULL;
    }
    d2_pool_block_t *nb = pool_alloc_block(q->pool, new_bytes, q);
    if (nb == NULL) {
        q->grow_failures++;
        return NULL;
    }
    size_t copy = copy_bytes;
    if (copy > old_bytes) { copy = old_bytes; }
    if (copy > new_bytes) { copy = new_bytes; }
    if (copy > 0) {
        memcpy(block_payload(nb), old_ptr, copy);
    }
    pool_release_block(q->pool, ob);
    q->used_bytes = q->used_bytes - old_bytes + new_bytes;
    if (q->used_bytes > q->peak_bytes) { q->peak_bytes = q->used_bytes; }
    q->grow_calls++;
    return block_payload(nb);
}

bool d2_quota_get_stats(const d2_quota_t *q, d2_quota_stats_t *out) {
    if (q == NULL || out == NULL) { return false; }
    out->limit = q->limit;
    out->used_bytes = q->used_bytes;
    out->peak_bytes = q->peak_bytes;
    out->alloc_calls = q->alloc_calls;
    out->alloc_failures = q->alloc_failures;
    out->release_calls = q->release_calls;
    out->release_rejects = q->release_rejects;
    out->grow_calls = q->grow_calls;
    out->grow_failures = q->grow_failures;
    return true;
}

void d2_lease_ledger_init(d2_lease_ledger_t *ledger) {
    if (ledger == NULL) { return; }
    memset(ledger, 0, sizeof *ledger);
    ledger->bytes_limit = D2_RAW_LEASE_BYTES;
    ledger->leases_limit = D2_RAW_LEASES;
    ledger->fds_limit = D2_RAW_FDS;
    ledger->next_lease_id = 1u;
    ledger->next_fd_id = 1u;
}

bool d2_lease_acquire(d2_lease_ledger_t *ledger, size_t bytes, d2_raw_lease_t *token) {
    if (token != NULL) { memset(token, 0, sizeof *token); }
    if (ledger == NULL || token == NULL || bytes == 0) {
        if (ledger != NULL) { ledger->lease_acquire_failures++; }
        return false;
    }
    if (ledger->leases_used >= ledger->leases_limit || bytes > ledger->bytes_limit ||
        ledger->bytes_used > ledger->bytes_limit - bytes) {
        ledger->lease_acquire_failures++;
        return false;
    }
    ledger->bytes_used += bytes;
    if (ledger->bytes_used > ledger->peak_bytes) { ledger->peak_bytes = ledger->bytes_used; }
    ledger->leases_used++;
    if (ledger->leases_used > ledger->peak_leases) { ledger->peak_leases = ledger->leases_used; }
    token->owner = ledger;
    token->bytes = bytes;
    token->id = ledger->next_lease_id++;
    token->active = true;
    ledger->lease_acquires++;
    return true;
}

bool d2_lease_release(d2_lease_ledger_t *ledger, d2_raw_lease_t *token) {
    if (ledger == NULL || token == NULL || token->owner != ledger || !token->active ||
        token->bytes == 0 || token->bytes > ledger->bytes_used || ledger->leases_used == 0) {
        if (ledger != NULL) { ledger->lease_release_rejects++; }
        return false;
    }
    ledger->bytes_used -= token->bytes;
    ledger->leases_used--;
    token->owner = NULL;
    token->bytes = 0;
    token->id = 0;
    token->active = false;
    ledger->lease_releases++;
    return true;
}

bool d2_fd_quota_acquire(d2_lease_ledger_t *ledger, d2_raw_fd_token_t *token) {
    if (token != NULL) { memset(token, 0, sizeof *token); }
    if (ledger == NULL || token == NULL || ledger->fds_used >= ledger->fds_limit) {
        if (ledger != NULL) { ledger->fd_acquire_failures++; }
        return false;
    }
    ledger->fds_used++;
    if (ledger->fds_used > ledger->peak_fds) { ledger->peak_fds = ledger->fds_used; }
    token->owner = ledger;
    token->id = ledger->next_fd_id++;
    token->active = true;
    ledger->fd_acquires++;
    return true;
}

bool d2_fd_quota_release(d2_lease_ledger_t *ledger, d2_raw_fd_token_t *token) {
    if (ledger == NULL || token == NULL || token->owner != ledger || !token->active ||
        ledger->fds_used == 0) {
        if (ledger != NULL) { ledger->fd_release_rejects++; }
        return false;
    }
    ledger->fds_used--;
    token->owner = NULL;
    token->id = 0;
    token->active = false;
    ledger->fd_releases++;
    return true;
}
