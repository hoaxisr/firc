#define _GNU_SOURCE /* NOLINT(bugprone-reserved-identifier): syscall()/gettid()/O_CLOEXEC/O_DIRECTORY */

#include "dsypolicy_io.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#if defined(__linux__)
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <stdint.h>
#endif

/* ------------------------------------------------------------------ */
/* Small helpers: LE integers, CRC32, why strings, thread id, time.    */

static uint32_t crc_update_raw(uint32_t c, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
        }
    }
    return c;
}

uint32_t pol_io_crc32(const uint8_t *data, size_t len)
{
    if (data == NULL) {
        return 0;
    }
    return ~crc_update_raw(0xFFFFFFFFu, data, len);
}

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u64(uint8_t *p, uint64_t v)
{
    put_u32(p, (uint32_t)v);
    put_u32(p + 4, (uint32_t)(v >> 32));
}

static uint64_t get_u64(const uint8_t *p)
{
    return (uint64_t)get_u32(p) | ((uint64_t)get_u32(p + 4) << 32);
}

static void why_clear(char *why, size_t cap)
{
    if (why != NULL && cap > 0) {
        why[0] = '\0';
    }
}

#if defined(__GNUC__)
__attribute__((format(printf, 3, 4)))
#endif
static void why_set(char *why, size_t cap, const char *fmt, ...)
{
    if (why == NULL || cap == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(why, cap, fmt, ap);
    va_end(ap);
}

static unsigned long policy_tid(void)
{
#if defined(__linux__)
    return (unsigned long)syscall(SYS_gettid);
#else
    return (unsigned long)(uintptr_t)pthread_self();
#endif
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* ------------------------------------------------------------------ */
/* EWMA helpers (exact legacy dsymem.c v3 rule).                       */

uint32_t pol_io_ewma_encode(double ewma_ms)
{
    if (!(ewma_ms > 0.0)) {
        return 0; /* zero, negative and NaN */
    }
    double mf = ewma_ms * 1000.0 + 0.5;
    if (mf >= 4294967295.0) {
        return 0xFFFFFFFFu;
    }
    return (uint32_t)mf;
}

double pol_io_ewma_decode(uint32_t ewma_us)
{
    return (double)ewma_us / 1000.0;
}

/* ------------------------------------------------------------------ */
/* Streaming writer.                                                   */

void pol_io_writer_init(pol_io_writer_t *w, pol_io_emit_fn emit, void *ctx)
{
    memset(w, 0, sizeof *w);
    w->emit = emit;
    w->ctx = ctx;
    w->crc = 0xFFFFFFFFu;
    w->max_size = (uint32_t)POLICY_FILE_MAX;
}

void pol_io_writer_init_limit(pol_io_writer_t *w, pol_io_emit_fn emit, void *ctx, uint32_t max_size)
{
    pol_io_writer_init(w, emit, ctx);
    if (max_size == 0 || max_size > (uint32_t)POLICY_FILE_MAX) {
        max_size = (uint32_t)POLICY_FILE_MAX;
    }
    w->max_size = max_size;
}

void pol_io_writer_bytes(pol_io_writer_t *w, const void *data, size_t len)
{
    if (w == NULL || w->failed) {
        return;
    }
    if (len == 0) {
        return;
    }
    if (data == NULL || w->finished) {
        w->failed = 1;
        w->emit_errno = EINVAL;
        errno = EINVAL;
        return;
    }
    if (w->total > (uint64_t)w->max_size || (uint64_t)len > (uint64_t)w->max_size - w->total) {
        w->failed = 1;
        w->over_limit = 1;
        w->emit_errno = EFBIG;
        errno = EFBIG;
        return;
    }
    if (w->emit == NULL) {
        w->failed = 1;
        w->emit_errno = EINVAL;
        errno = EINVAL;
        return;
    }
    w->crc = crc_update_raw(w->crc, (const uint8_t *)data, len);
    w->total += (uint64_t)len;
    int rc = w->emit(w->ctx, (const uint8_t *)data, len);
    if (rc != 0) {
        w->failed = 1;
        w->emit_errno = errno != 0 ? errno : EIO;
        errno = w->emit_errno;
    }
}

void pol_io_writer_u8(pol_io_writer_t *w, uint8_t v)
{
    pol_io_writer_bytes(w, &v, 1);
}

void pol_io_writer_u16(pol_io_writer_t *w, uint16_t v)
{
    uint8_t b[2];
    put_u16(b, v);
    pol_io_writer_bytes(w, b, sizeof b);
}

void pol_io_writer_u32(pol_io_writer_t *w, uint32_t v)
{
    uint8_t b[4];
    put_u32(b, v);
    pol_io_writer_bytes(w, b, sizeof b);
}

void pol_io_writer_u64(pol_io_writer_t *w, uint64_t v)
{
    uint8_t b[8];
    put_u64(b, v);
    pol_io_writer_bytes(w, b, sizeof b);
}

int pol_io_writer_finish(pol_io_writer_t *w)
{
    if (w == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (w->finished) {
        w->failed = 1;
        w->emit_errno = EINVAL;
        errno = EINVAL;
        return -1;
    }
    if (w->failed) {
        errno = w->emit_errno != 0 ? w->emit_errno : EIO;
        return -1;
    }
    if (w->total > (uint64_t)w->max_size || (uint64_t)4 > (uint64_t)w->max_size - w->total) {
        w->failed = 1;
        w->over_limit = 1;
        w->emit_errno = EFBIG;
        errno = EFBIG;
        return -1;
    }
    uint8_t b[4];
    put_u32(b, ~w->crc);
    w->finished = 1; /* set before emitting so a re-entrant failure cannot finish twice */
    uint64_t before = w->total;
    w->crc = crc_update_raw(w->crc, b, sizeof b);
    w->total += 4;
    if (w->emit == NULL) {
        w->failed = 1;
        w->emit_errno = EINVAL;
        w->total = before;
        errno = EINVAL;
        return -1;
    }
    int rc = w->emit(w->ctx, b, sizeof b);
    if (rc != 0) {
        w->failed = 1;
        w->emit_errno = errno != 0 ? errno : EIO;
        w->total = before;
        errno = w->emit_errno;
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Canonical document validation + encoding.                           */

static int id_ok(const uint8_t *p, size_t len)
{
    if (p == NULL || len < 1 || len > POLICY_ID_MAX) {
        return 0;
    }
    return memchr(p, 0, len) == NULL;
}

static int bytes_ok(const void *p, size_t len, size_t min_len, size_t max_len)
{
    if (len < min_len || len > max_len) {
        return 0;
    }
    if (len == 0) {
        return 1;
    }
    if (p == NULL) {
        return 0;
    }
    return memchr(p, 0, len) == NULL;
}

/* Lexicographic comparison of two byte strings (unsigned bytes; shorter
 * prefix orders first). */
static int bytes_cmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
    size_t n = alen < blen ? alen : blen;
    int c = n > 0 ? memcmp(a, b, n) : 0;
    if (c != 0) {
        return c < 0 ? -1 : 1;
    }
    if (alen == blen) {
        return 0;
    }
    return alen < blen ? -1 : 1;
}

static int intro_cmp(const pol_io_intro_t *a, const pol_io_intro_t *b)
{
    if (a->proto != b->proto) {
        return a->proto < b->proto ? -1 : 1;
    }
    int c = bytes_cmp(a->route, a->route_len, b->route, b->route_len);
    if (c != 0) {
        return c;
    }
    return bytes_cmp((const uint8_t *)a->host, a->host_len, (const uint8_t *)b->host, b->host_len);
}

static int validate_doc(const pol_io_doc_t *doc)
{
    if (doc == NULL) {
        return -1;
    }
    if (doc->version != 0 && doc->version != FIRC_POLICY_VERSION) {
        return -1;
    }
    if ((doc->flags & (uint16_t)~FIRC_POLICY_FLAGS_KNOWN) != 0) {
        return -1;
    }
    if (!bytes_ok(doc->token, doc->token_len, 0, POLICY_TOKEN_MAX)) {
        return -1;
    }
    if (doc->baseline_n > POLICY_MAX_BASELINE || doc->entries_n > POLICY_MAX_ENTRIES ||
        doc->intro_n > POLICY_MAX_INTRO_KEYS) {
        return -1;
    }
    if ((doc->flags & FIRC_POLICY_FLAG_TOMBSTONE) != 0) {
        if ((doc->flags & FIRC_POLICY_FLAG_CLEARED) == 0) {
            return -1;
        }
        if (doc->token_len != 0 || doc->baseline_n != 0 || doc->entries_n != 0 || doc->intro_n != 0) {
            return -1;
        }
    }
    if (doc->baseline_n > 0 && doc->baseline == NULL) {
        return -1;
    }
    for (uint16_t i = 0; i < doc->baseline_n; i++) {
        const pol_io_id_t *id = &doc->baseline[i];
        if (!id_ok(id->data, id->len)) {
            return -1;
        }
        if (i > 0 && bytes_cmp(doc->baseline[i - 1].data, doc->baseline[i - 1].len, id->data, id->len) >= 0) {
            return -1;
        }
    }
    if (doc->entries_n > 0 && doc->entries == NULL) {
        return -1;
    }
    for (uint32_t i = 0; i < doc->entries_n; i++) {
        const pol_io_entry_t *e = &doc->entries[i];
        if (!bytes_ok(e->key, e->key_len, 1, POLICY_KEY_MAX)) {
            return -1;
        }
        if (i > 0) {
            const pol_io_entry_t *prev = &doc->entries[i - 1];
            if (bytes_cmp((const uint8_t *)prev->key, prev->key_len, (const uint8_t *)e->key, e->key_len) >= 0) {
                return -1;
            }
        }
        if (e->hosts_n > POLICY_HOSTS_MAX) {
            return -1;
        }
        for (uint8_t h = 0; h < e->hosts_n; h++) {
            if (!bytes_ok(e->hosts[h], e->host_len[h], 1, POLICY_HOSTKEY_MAX)) {
                return -1;
            }
            for (uint8_t k = 0; k < h; k++) {
                if (e->host_len[k] == e->host_len[h] &&
                    memcmp(e->hosts[k], e->hosts[h], e->host_len[h]) == 0) {
                    return -1;
                }
            }
        }
        if (e->stats_n < 1 || e->stats_n > POLICY_FORMAT_MAX_STATS || e->stats == NULL) {
            return -1;
        }
        for (uint16_t k = 0; k < e->stats_n; k++) {
            const pol_io_stat_t *st = &e->stats[k];
            if (!id_ok(st->id.data, st->id.len)) {
                return -1;
            }
            if (k > 0) {
                const pol_io_stat_t *prev = &e->stats[k - 1];
                if (bytes_cmp(prev->id.data, prev->id.len, st->id.data, st->id.len) >= 0) {
                    return -1;
                }
            }
            if (st->n == 0 || st->s > st->n) {
                return -1;
            }
            if (!bytes_ok(st->reason, st->reason_len, 0, POLICY_REASON_MAX - 1)) {
                return -1;
            }
        }
    }
    if (doc->intro_n > 0 && doc->intro == NULL) {
        return -1;
    }
    for (uint32_t i = 0; i < doc->intro_n; i++) {
        const pol_io_intro_t *it = &doc->intro[i];
        if (it->proto > 1) {
            return -1;
        }
        if (!bytes_ok(it->route, it->route_len, 0, POLICY_TOKEN_MAX)) {
            return -1;
        }
        if (!bytes_ok(it->host, it->host_len, 1, POLICY_INTRO_HOST_MAX)) {
            return -1;
        }
        if (it->tried_n > POLICY_MAX_INTRO_IDS) {
            return -1;
        }
        if (it->tried_n > 0 && it->tried == NULL) {
            return -1;
        }
        for (uint16_t k = 0; k < it->tried_n; k++) {
            if (k > 0 && it->tried[k - 1] >= it->tried[k]) {
                return -1;
            }
        }
        if (i > 0 && intro_cmp(&doc->intro[i - 1], it) >= 0) {
            return -1;
        }
    }
    return 0;
}

static void enc_id(pol_io_writer_t *w, const pol_io_id_t *id)
{
    pol_io_writer_u8(w, id->len);
    pol_io_writer_bytes(w, id->data, id->len);
}

int pol_io_writer_encode_doc(pol_io_writer_t *w, const pol_io_doc_t *doc)
{
    if (w == NULL || w->failed || w->finished || validate_doc(doc) != 0) {
        if (w != NULL && !w->failed && !w->finished) {
            w->failed = 1;
            w->emit_errno = EINVAL;
        }
        errno = EINVAL;
        return -1;
    }
    pol_io_writer_bytes(w, FIRC_POLICY_MAGIC, FIRC_POLICY_MAGIC_LEN);
    pol_io_writer_u16(w, (uint16_t)FIRC_POLICY_VERSION);
    pol_io_writer_u16(w, doc->flags);
    pol_io_writer_u8(w, doc->token_len);
    pol_io_writer_bytes(w, doc->token, doc->token_len);
    pol_io_writer_u16(w, doc->baseline_n);
    for (uint16_t i = 0; i < doc->baseline_n; i++) {
        enc_id(w, &doc->baseline[i]);
    }
    pol_io_writer_u32(w, doc->entries_n);
    pol_io_writer_u32(w, doc->intro_n);
    for (uint32_t i = 0; i < doc->entries_n; i++) {
        const pol_io_entry_t *e = &doc->entries[i];
        pol_io_writer_u16(w, e->key_len);
        pol_io_writer_bytes(w, e->key, e->key_len);
        pol_io_writer_u64(w, e->updated);
        pol_io_writer_u64(w, e->switched);
        pol_io_writer_u8(w, e->hosts_n);
        for (uint8_t h = 0; h < e->hosts_n; h++) {
            pol_io_writer_u8(w, e->host_len[h]);
            pol_io_writer_bytes(w, e->hosts[h], e->host_len[h]);
        }
        pol_io_writer_u16(w, e->stats_n);
        for (uint16_t k = 0; k < e->stats_n; k++) {
            const pol_io_stat_t *st = &e->stats[k];
            enc_id(w, &st->id);
            pol_io_writer_u32(w, st->s);
            pol_io_writer_u32(w, st->n);
            pol_io_writer_u32(w, pol_io_ewma_encode(st->ewma_ms));
            pol_io_writer_u8(w, st->reason_len);
            pol_io_writer_bytes(w, st->reason, st->reason_len);
        }
    }
    for (uint32_t i = 0; i < doc->intro_n; i++) {
        const pol_io_intro_t *it = &doc->intro[i];
        pol_io_writer_u8(w, it->proto);
        pol_io_writer_u8(w, it->route_len);
        pol_io_writer_bytes(w, it->route, it->route_len);
        pol_io_writer_u8(w, it->host_len);
        pol_io_writer_bytes(w, it->host, it->host_len);
        pol_io_writer_u16(w, it->tried_n);
        for (uint16_t k = 0; k < it->tried_n; k++) {
            pol_io_writer_u64(w, it->tried[k]);
        }
    }
    if (w->failed) {
        errno = w->emit_errno != 0 ? w->emit_errno : EIO;
        return -1;
    }
    if (pol_io_writer_finish(w) != 0) {
        return -1;
    }
    return 0;
}

int pol_io_writer_encode_tombstone(pol_io_writer_t *w)
{
    if (w == NULL || w->failed || w->finished) {
        if (w != NULL && !w->failed && !w->finished) {
            w->failed = 1;
            w->emit_errno = EINVAL;
        }
        errno = EINVAL;
        return -1;
    }
    pol_io_writer_bytes(w, FIRC_POLICY_MAGIC, FIRC_POLICY_MAGIC_LEN);
    pol_io_writer_u16(w, (uint16_t)FIRC_POLICY_VERSION);
    pol_io_writer_u16(w, (uint16_t)(FIRC_POLICY_FLAG_TOMBSTONE | FIRC_POLICY_FLAG_CLEARED));
    pol_io_writer_u8(w, 0);  /* token_len */
    pol_io_writer_u16(w, 0); /* baseline_n */
    pol_io_writer_u32(w, 0); /* entries_n */
    pol_io_writer_u32(w, 0); /* intro_n */
    if (w->failed || pol_io_writer_finish(w) != 0) {
        return -1;
    }
    return 0;
}

int pol_io_encode_doc(const pol_io_doc_t *doc, pol_io_emit_fn emit, void *ctx)
{
    if (emit == NULL) {
        errno = EINVAL;
        return -1;
    }
    pol_io_writer_t w;
    pol_io_writer_init(&w, emit, ctx);
    return pol_io_writer_encode_doc(&w, doc);
}

int pol_io_encode_tombstone(pol_io_emit_fn emit, void *ctx)
{
    if (emit == NULL) {
        errno = EINVAL;
        return -1;
    }
    pol_io_writer_t w;
    pol_io_writer_init(&w, emit, ctx);
    return pol_io_writer_encode_tombstone(&w);
}

struct pol_io_smallbuf {
    uint8_t *p;
    size_t cap;
    size_t len;
    int err;
};

static int smallbuf_emit(void *ctx, const uint8_t *data, size_t len)
{
    struct pol_io_smallbuf *b = ctx;
    if (b->err || len > b->cap - b->len) {
        b->err = 1;
        errno = ENOSPC;
        return -1;
    }
    memcpy(b->p + b->len, data, len);
    b->len += len;
    return 0;
}

int pol_io_encode_tombstone_buf(uint8_t *out, size_t cap, size_t *out_len)
{
    if (out == NULL || out_len == NULL || cap < FIRC_POLICY_TOMBSTONE_FILE_SIZE) {
        return -1;
    }
    struct pol_io_smallbuf b = { .p = out, .cap = cap, .len = 0, .err = 0 };
    if (pol_io_encode_tombstone(smallbuf_emit, &b) != 0 || b.err) {
        return -1;
    }
    *out_len = b.len;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Bounded staging arena.                                              */

#define POL_IO_ALIGN 16u

struct pol_io_chunk {
    struct pol_io_chunk *next;
    size_t cap;
    size_t used;
};

struct pol_io_pool {
    pol_io_alloc_t alloc;
    struct pol_io_chunk *head;
    size_t total;
    size_t cap;
    int err; /* 0 none, 1 cap exceeded, 2 OOM */
};

static size_t align_up(size_t n)
{
    if (n > SIZE_MAX - (POL_IO_ALIGN - 1u)) {
        return 0;
    }
    return (n + (POL_IO_ALIGN - 1u)) & ~(size_t)(POL_IO_ALIGN - 1u);
}

static size_t pool_chunk_hdr(void)
{
    static size_t v;
    if (v == 0) {
        size_t s = align_up(sizeof(struct pol_io_chunk));
        v = s != 0 ? s : POL_IO_ALIGN;
    }
    return v;
}

static void *pool_alloc(struct pol_io_pool *pool, size_t n)
{
    if (pool == NULL || n == 0) {
        return NULL;
    }
    size_t need = align_up(n);
    if (need == 0) {
        pool->err = 1;
        return NULL;
    }
    const size_t hdr = pool_chunk_hdr();
    struct pol_io_chunk *c = pool->head;
    if (c != NULL && c->cap - c->used >= need) {
        uint8_t *p = (uint8_t *)c + hdr + c->used;
        c->used += need;
        memset(p, 0, n);
        return p;
    }
    size_t want = need < 1024u ? 1024u : need;
    if (want > SIZE_MAX - hdr) {
        pool->err = 1;
        return NULL;
    }
    size_t chunk_bytes = hdr + want;
    if (pool->total > pool->cap || chunk_bytes > pool->cap - pool->total) {
        pool->err = 1;
        return NULL;
    }
    c = pool->alloc.alloc(pool->alloc.ctx, chunk_bytes);
    if (c == NULL) {
        pool->err = 2;
        return NULL;
    }
    c->next = pool->head;
    c->cap = want;
    c->used = need;
    pool->head = c;
    pool->total += chunk_bytes;
    uint8_t *p = (uint8_t *)c + hdr;
    memset(p, 0, n);
    return p;
}

static void pool_release(pol_io_alloc_t alloc, void *head)
{
    struct pol_io_chunk *c = head;
    while (c != NULL) {
        struct pol_io_chunk *next = c->next;
        alloc.free(alloc.ctx, c);
        c = next;
    }
}

static void *default_alloc_fn(void *ctx, size_t size)
{
    (void)ctx;
    return malloc(size);
}

static void default_free_fn(void *ctx, void *ptr)
{
    (void)ctx;
    free(ptr);
}

static pol_io_alloc_t resolve_alloc(const pol_io_alloc_t *in)
{
    pol_io_alloc_t a;
    if (in != NULL && in->alloc != NULL && in->free != NULL) {
        a.ctx = in->ctx;
        a.alloc = in->alloc;
        a.free = in->free;
    } else {
        a.ctx = NULL;
        a.alloc = default_alloc_fn;
        a.free = default_free_fn;
    }
    return a;
}

void pol_io_doc_free(pol_io_doc_t *doc)
{
    if (doc == NULL) {
        return;
    }
    if (doc->pool_head != NULL) {
        pool_release(doc->alloc, doc->pool_head);
    }
    memset(doc, 0, sizeof *doc);
}

/* ------------------------------------------------------------------ */
/* Strict streaming reader (16 KiB buffer, two passes).                */

struct pol_io_file_sig {
    dev_t dev;
    ino_t ino;
    off_t size;
    long long msec, mnsec;
    long long csec, cnsec;
};

static void sig_from_stat(const struct stat *st, struct pol_io_file_sig *sig)
{
    memset(sig, 0, sizeof *sig);
    sig->dev = st->st_dev;
    sig->ino = st->st_ino;
    sig->size = st->st_size;
#if defined(__APPLE__)
    sig->msec = (long long)st->st_mtimespec.tv_sec;
    sig->mnsec = (long long)st->st_mtimespec.tv_nsec;
    sig->csec = (long long)st->st_ctimespec.tv_sec;
    sig->cnsec = (long long)st->st_ctimespec.tv_nsec;
#else
    sig->msec = (long long)st->st_mtim.tv_sec;
    sig->mnsec = (long long)st->st_mtim.tv_nsec;
    sig->csec = (long long)st->st_ctim.tv_sec;
    sig->cnsec = (long long)st->st_ctim.tv_nsec;
#endif
}

static int sig_equal(const struct pol_io_file_sig *a, const struct pol_io_file_sig *b)
{
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->msec == b->msec &&
           a->mnsec == b->mnsec && a->csec == b->csec && a->cnsec == b->cnsec;
}

/* Verifies either the open fd or the path still matches the initial signature. */
static int sig_still_same(int fd, const char *path, const struct pol_io_file_sig *init)
{
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return 0;
    }
    struct pol_io_file_sig a;
    sig_from_stat(&st, &a);
    if (!sig_equal(&a, init)) {
        return 0;
    }
    if (stat(path, &st) != 0) {
        return 0;
    }
    sig_from_stat(&st, &a);
    return sig_equal(&a, init);
}

struct pol_io_ioctx {
    uint8_t buf[POLICY_IO_BUF];
    int fd;
    size_t pos;
    size_t len;
    uint64_t consumed;
    uint64_t limit;
    uint32_t crc;
    int crc_on;
    int sys_err;
    int short_read;
};

static int st_fill(struct pol_io_ioctx *st)
{
    if (st->pos < st->len) {
        return 1;
    }
    if (st->consumed >= st->limit) {
        st->short_read = 1;
        return 0;
    }
    st->pos = 0;
    st->len = 0;
    uint64_t remain = st->limit - st->consumed;
    size_t want = remain < (uint64_t)POLICY_IO_BUF ? (size_t)remain : POLICY_IO_BUF;
    for (;;) {
        ssize_t r = read(st->fd, st->buf, want);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            st->sys_err = errno != 0 ? errno : EIO;
            return -1;
        }
        if (r == 0) {
            st->short_read = 1;
            return 0;
        }
        st->len = (size_t)r;
        return 1;
    }
}

static int st_read(struct pol_io_ioctx *st, void *out, size_t n)
{
    uint8_t *o = out;
    while (n > 0) {
        if (st->pos >= st->len) {
            int rc = st_fill(st);
            if (rc <= 0) {
                return -1;
            }
        }
        size_t take = st->len - st->pos;
        if (take > n) {
            take = n;
        }
        memcpy(o, st->buf + st->pos, take);
        if (st->crc_on) {
            st->crc = crc_update_raw(st->crc, st->buf + st->pos, take);
        }
        st->pos += take;
        st->consumed += take;
        o += take;
        n -= take;
    }
    return 0;
}

static int st_drain(struct pol_io_ioctx *st)
{
    while (st->consumed < st->limit) {
        if (st->pos >= st->len) {
            int rc = st_fill(st);
            if (rc <= 0) {
                return -1;
            }
        }
        size_t take = st->len - st->pos;
        if ((uint64_t)take > st->limit - st->consumed) {
            take = (size_t)(st->limit - st->consumed);
        }
        if (st->crc_on) {
            st->crc = crc_update_raw(st->crc, st->buf + st->pos, take);
        }
        st->pos += take;
        st->consumed += take;
    }
    return 0;
}

/* 0 = ok, 1 = EOF before n bytes, -1 = syscall error */
static int read_full_fd(int fd, uint8_t *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, out + got, n - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return 1;
        }
        got += (size_t)r;
    }
    return 0;
}

/* 1 = EOF (no extra byte), 0 = data available, -1 = syscall error */
static int probe_eof_fd(int fd)
{
    uint8_t b;
    for (;;) {
        ssize_t r = read(fd, &b, 1);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return 1;
        }
        return 0;
    }
}

/* Reads a 4-byte trailer; returns 0 ok, 1 short/EOF, -1 syscall error. */
static int read_trailer(int fd, uint32_t *out)
{
    uint8_t b[4];
    int rc = read_full_fd(fd, b, sizeof b);
    if (rc != 0) {
        return rc;
    }
    *out = get_u32(b);
    return 0;
}

static int rd_u8(struct pol_io_ioctx *st, uint8_t *v)
{
    return st_read(st, v, 1);
}

static int rd_u16(struct pol_io_ioctx *st, uint16_t *v)
{
    uint8_t b[2];
    if (st_read(st, b, sizeof b) != 0) {
        return -1;
    }
    *v = get_u16(b);
    return 0;
}

static int rd_u32(struct pol_io_ioctx *st, uint32_t *v)
{
    uint8_t b[4];
    if (st_read(st, b, sizeof b) != 0) {
        return -1;
    }
    *v = get_u32(b);
    return 0;
}

static int rd_u64(struct pol_io_ioctx *st, uint64_t *v)
{
    uint8_t b[8];
    if (st_read(st, b, sizeof b) != 0) {
        return -1;
    }
    *v = get_u64(b);
    return 0;
}

struct pol_io_hdr {
    uint16_t version;
    uint16_t flags;
    uint8_t token_len;
    uint8_t token[POLICY_TOKEN_MAX + 1];
    uint16_t baseline_n;
    uint32_t entries_n;
    uint32_t intro_n;
    uint32_t crc;
};

/* Parses and validates the header in pass 1 (CRC updating is done by st). */
static int parse_header_p1(struct pol_io_ioctx *st, struct pol_io_hdr *h, char *why, size_t why_cap)
{
    uint8_t magic[4];
    if (st_read(st, magic, sizeof magic) != 0) {
        why_set(why, why_cap, "truncated header");
        return -1;
    }
    if (memcmp(magic, FIRC_POLICY_MAGIC, FIRC_POLICY_MAGIC_LEN) != 0) {
        why_set(why, why_cap, "bad magic");
        return -1;
    }
    if (rd_u16(st, &h->version) != 0) {
        why_set(why, why_cap, "truncated header");
        return -1;
    }
    if (h->version != FIRC_POLICY_VERSION) {
        why_set(why, why_cap, "unsupported version %u", (unsigned)h->version);
        return -1;
    }
    if (rd_u16(st, &h->flags) != 0) {
        why_set(why, why_cap, "truncated header");
        return -1;
    }
    if ((h->flags & (uint16_t)~FIRC_POLICY_FLAGS_KNOWN) != 0) {
        why_set(why, why_cap, "unknown flags 0x%04x", (unsigned)h->flags);
        return -1;
    }
    if (rd_u8(st, &h->token_len) != 0) {
        why_set(why, why_cap, "truncated header");
        return -1;
    }
    if (h->token_len > POLICY_TOKEN_MAX) {
        why_set(why, why_cap, "token too long");
        return -1;
    }
    if (h->token_len > 0) {
        if (st_read(st, h->token, h->token_len) != 0) {
            why_set(why, why_cap, "truncated token");
            return -1;
        }
        if (memchr(h->token, 0, h->token_len) != NULL) {
            why_set(why, why_cap, "NUL in token");
            return -1;
        }
    }
    h->token[h->token_len] = 0;
    if (rd_u16(st, &h->baseline_n) != 0) {
        why_set(why, why_cap, "truncated header");
        return -1;
    }
    if (h->baseline_n > POLICY_MAX_BASELINE) {
        why_set(why, why_cap, "baseline limit exceeded");
        return -1;
    }
    uint8_t prev[POLICY_ID_MAX];
    size_t prev_len = 0;
    for (uint16_t i = 0; i < h->baseline_n; i++) {
        uint8_t id_len;
        if (rd_u8(st, &id_len) != 0) {
            why_set(why, why_cap, "truncated baseline");
            return -1;
        }
        if (id_len < 1 || id_len > POLICY_ID_MAX) {
            why_set(why, why_cap, "invalid baseline ID length");
            return -1;
        }
        uint8_t id[POLICY_ID_MAX];
        if (st_read(st, id, id_len) != 0) {
            why_set(why, why_cap, "truncated baseline");
            return -1;
        }
        if (memchr(id, 0, id_len) != NULL) {
            why_set(why, why_cap, "NUL in baseline ID");
            return -1;
        }
        if (i > 0 && bytes_cmp(prev, prev_len, id, id_len) >= 0) {
            why_set(why, why_cap, "baseline IDs not strictly sorted or duplicate");
            return -1;
        }
        memcpy(prev, id, id_len);
        prev_len = id_len;
    }
    if (rd_u32(st, &h->entries_n) != 0) {
        why_set(why, why_cap, "truncated header");
        return -1;
    }
    if (h->entries_n > POLICY_MAX_ENTRIES) {
        why_set(why, why_cap, "entries limit exceeded");
        return -1;
    }
    if (rd_u32(st, &h->intro_n) != 0) {
        why_set(why, why_cap, "truncated header");
        return -1;
    }
    if (h->intro_n > POLICY_MAX_INTRO_KEYS) {
        why_set(why, why_cap, "intro limit exceeded");
        return -1;
    }
    if ((h->flags & FIRC_POLICY_FLAG_TOMBSTONE) != 0) {
        if ((h->flags & FIRC_POLICY_FLAG_CLEARED) == 0) {
            why_set(why, why_cap, "TOMBSTONE without CLEARED flag");
            return -1;
        }
        if (h->token_len != 0 || h->baseline_n != 0 || h->entries_n != 0 || h->intro_n != 0) {
            why_set(why, why_cap, "TOMBSTONE with non-empty fields");
            return -1;
        }
    }
    return 0;
}

struct pol_io_pass2 {
    struct pol_io_pool pool;
    pol_io_alloc_t alloc;
};

/* Adds a staging allocation; maps pool failure to why + distinct result. */
static void *p2_alloc(struct pol_io_pass2 *p2, size_t n, pol_io_read_result_t *res, char *why,
                      size_t why_cap)
{
    void *ptr = pool_alloc(&p2->pool, n);
    if (ptr == NULL) {
        if (p2->pool.err == 1) {
            why_set(why, why_cap, "staging cap exceeded");
            *res = POL_IO_READ_TOO_LARGE;
        } else {
            why_set(why, why_cap, "out of memory");
            *res = POL_IO_READ_OOM;
        }
    }
    return ptr;
}

struct pol_io_dup_index {
    uint32_t off[POLICY_MAX_ENTRIES];
    uint32_t hash[POLICY_MAX_ENTRIES];
    size_t n;
};

/* Decodes pass 2 into staging.  Returns 0 or -1 with *res/why set. */
static int decode_pass2(int fd, const char *path, uint64_t body_size, const struct pol_io_hdr *p1,
                        unsigned char *work, const struct pol_io_read_opts *opts,
                        pol_io_alloc_t alloc, size_t staging_cap,
                        const struct pol_io_file_sig *init, pol_io_doc_t *out, char *why,
                        size_t why_cap, pol_io_read_result_t *res)
{
    struct pol_io_ioctx *st = (struct pol_io_ioctx *)work;
    if (lseek(fd, 0, SEEK_SET) != 0) {
        why_set(why, why_cap, "lseek failed (errno=%d)", errno);
        *res = POL_IO_READ_IO;
        return -1;
    }
    memset(st, 0, sizeof *st);
    st->fd = fd;
    st->limit = body_size;
    st->crc = 0xFFFFFFFFu;
    st->crc_on = 1; /* pass 2 re-checks the body CRC against pass 1 */

    struct pol_io_pass2 p2;
    memset(&p2, 0, sizeof p2);
    p2.alloc = alloc;
    p2.pool.alloc = alloc;
    p2.pool.cap = staging_cap;
    *res = POL_IO_READ_BAD;

    pol_io_doc_t doc;
    memset(&doc, 0, sizeof doc);

    /* Header (validated in pass 1; re-read and compared byte-for-byte here
     * while copying strings/baseline into staging). */
    uint8_t magic[4];
    if (st_read(st, magic, sizeof magic) != 0 ||
        memcmp(magic, FIRC_POLICY_MAGIC, FIRC_POLICY_MAGIC_LEN) != 0) {
        why_set(why, why_cap, "header changed between passes or bad magic");
        goto fail;
    }
    uint16_t version = 0, flags = 0, baseline_n = 0;
    uint8_t token_len = 0;
    uint32_t entries_n = 0, intro_n = 0;
    uint8_t token[POLICY_TOKEN_MAX + 1];
    memset(token, 0, sizeof token);
    if (rd_u16(st, &version) != 0 || rd_u16(st, &flags) != 0 || rd_u8(st, &token_len) != 0) {
        why_set(why, why_cap, "truncated header");
        goto fail;
    }
    if (token_len > POLICY_TOKEN_MAX) {
        why_set(why, why_cap, "token too long");
        goto fail;
    }
    if (token_len > 0) {
        if (st_read(st, token, token_len) != 0) {
            why_set(why, why_cap, "truncated token");
            goto fail;
        }
        if (memchr(token, 0, token_len) != NULL) {
            why_set(why, why_cap, "NUL in token");
            goto fail;
        }
    }
    if (version != p1->version || flags != p1->flags || token_len != p1->token_len ||
        memcmp(token, p1->token, p1->token_len) != 0) {
        why_set(why, why_cap, "header changed between passes");
        goto fail;
    }
    doc.version = version;
    doc.flags = flags;
    doc.token_len = token_len;
    char *tok = p2_alloc(&p2, (size_t)token_len + 1u, res, why, why_cap);
    if (tok == NULL) {
        goto fail;
    }
    if (token_len > 0) {
        memcpy(tok, token, token_len);
    }
    tok[token_len] = 0;
    doc.token = tok;

    if (rd_u16(st, &baseline_n) != 0) {
        why_set(why, why_cap, "truncated header");
        goto fail;
    }
    if (baseline_n > POLICY_MAX_BASELINE) {
        why_set(why, why_cap, "baseline limit exceeded");
        goto fail;
    }
    if (baseline_n != p1->baseline_n) {
        why_set(why, why_cap, "header changed between passes");
        goto fail;
    }
    doc.baseline_n = baseline_n;
    if (baseline_n > 0) {
        pol_io_id_t *bl = p2_alloc(&p2, (size_t)baseline_n * sizeof(pol_io_id_t), res, why, why_cap);
        if (bl == NULL) {
            goto fail;
        }
        doc.baseline = bl;
        for (uint16_t i = 0; i < baseline_n; i++) {
            uint8_t id_len;
            if (rd_u8(st, &id_len) != 0) {
                why_set(why, why_cap, "truncated baseline");
                goto fail;
            }
            if (id_len < 1 || id_len > POLICY_ID_MAX) {
                why_set(why, why_cap, "invalid baseline ID length");
                goto fail;
            }
            if ((uint64_t)id_len > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated baseline");
                goto fail;
            }
            uint8_t *id = p2_alloc(&p2, (size_t)id_len + 1u, res, why, why_cap);
            if (id == NULL) {
                goto fail;
            }
            if (st_read(st, id, id_len) != 0) {
                why_set(why, why_cap, "truncated baseline");
                goto fail;
            }
            if (memchr(id, 0, id_len) != NULL) {
                why_set(why, why_cap, "NUL in baseline ID");
                goto fail;
            }
            id[id_len] = 0;
            if (i > 0 && bytes_cmp(bl[i - 1].data, bl[i - 1].len, id, id_len) >= 0) {
                why_set(why, why_cap, "baseline IDs not strictly sorted or duplicate");
                goto fail;
            }
            bl[i].data = id;
            bl[i].len = id_len;
        }
    }
    if (rd_u32(st, &entries_n) != 0 || rd_u32(st, &intro_n) != 0) {
        why_set(why, why_cap, "truncated header");
        goto fail;
    }
    if (entries_n > POLICY_MAX_ENTRIES || intro_n > POLICY_MAX_INTRO_KEYS) {
        why_set(why, why_cap, "header counts exceed limits");
        goto fail;
    }
    if (entries_n != p1->entries_n || intro_n != p1->intro_n) {
        why_set(why, why_cap, "header changed between passes");
        goto fail;
    }
    doc.entries_n = entries_n;
    doc.intro_n = intro_n;

    uint64_t remaining = st->limit - st->consumed;
    /* Minimum entry: key_len 2 + key 1 + updated 8 + switched 8 + hosts_n 1
     * + stats_n 2 + smallest stat (id_len 1 + id 1 + s 4 + n 4 + ewma 4 +
     * reason_len 1) = 42 bytes. */
    if ((uint64_t)entries_n * 42u > remaining) {
        why_set(why, why_cap, "entries exceed remaining file size");
        goto fail;
    }
    if (entries_n > 0) {
        pol_io_entry_t *ents = p2_alloc(&p2, (size_t)entries_n * sizeof(pol_io_entry_t), res, why,
                                        why_cap);
        if (ents == NULL) {
            goto fail;
        }
        doc.entries = ents;
        for (uint32_t i = 0; i < entries_n; i++) {
            pol_io_entry_t *e = &ents[i];
            uint16_t key_len;
            if (rd_u16(st, &key_len) != 0) {
                why_set(why, why_cap, "truncated entry");
                goto fail;
            }
            if (key_len < 1 || key_len > POLICY_KEY_MAX) {
                why_set(why, why_cap, "invalid key length");
                goto fail;
            }
            if ((uint64_t)key_len > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated key");
                goto fail;
            }
            char *key = p2_alloc(&p2, (size_t)key_len + 1u, res, why, why_cap);
            if (key == NULL) {
                goto fail;
            }
            if (st_read(st, key, key_len) != 0) {
                why_set(why, why_cap, "truncated key");
                goto fail;
            }
            if (memchr(key, 0, key_len) != NULL) {
                why_set(why, why_cap, "NUL in key");
                goto fail;
            }
            key[key_len] = 0;
            if (i > 0 && bytes_cmp((const uint8_t *)ents[i - 1].key, ents[i - 1].key_len,
                                   (const uint8_t *)key, key_len) >= 0) {
                why_set(why, why_cap, "entries not strictly sorted or duplicate key");
                goto fail;
            }
            e->key = key;
            e->key_len = key_len;
            if (rd_u64(st, &e->updated) != 0 || rd_u64(st, &e->switched) != 0) {
                why_set(why, why_cap, "truncated entry");
                goto fail;
            }
            if (rd_u8(st, &e->hosts_n) != 0) {
                why_set(why, why_cap, "truncated entry");
                goto fail;
            }
            if (e->hosts_n > POLICY_HOSTS_MAX) {
                why_set(why, why_cap, "hosts limit exceeded");
                goto fail;
            }
            for (uint8_t hi = 0; hi < e->hosts_n; hi++) {
                uint8_t hl;
                if (rd_u8(st, &hl) != 0) {
                    why_set(why, why_cap, "truncated host");
                    goto fail;
                }
                if (hl < 1 || hl > POLICY_HOSTKEY_MAX) {
                    why_set(why, why_cap, "invalid host length");
                    goto fail;
                }
                if ((uint64_t)hl > st->limit - st->consumed) {
                    why_set(why, why_cap, "truncated host");
                    goto fail;
                }
                char *host = p2_alloc(&p2, (size_t)hl + 1u, res, why, why_cap);
                if (host == NULL) {
                    goto fail;
                }
                if (st_read(st, host, hl) != 0) {
                    why_set(why, why_cap, "truncated host");
                    goto fail;
                }
                if (memchr(host, 0, hl) != NULL) {
                    why_set(why, why_cap, "NUL in host");
                    goto fail;
                }
                host[hl] = 0;
                for (uint8_t k = 0; k < hi; k++) {
                    if (e->host_len[k] == hl && memcmp(e->hosts[k], host, hl) == 0) {
                        why_set(why, why_cap, "duplicate host");
                        goto fail;
                    }
                }
                e->hosts[hi] = host;
                e->host_len[hi] = hl;
            }
            if (rd_u16(st, &e->stats_n) != 0) {
                why_set(why, why_cap, "truncated entry");
                goto fail;
            }
            if (e->stats_n < 1 || e->stats_n > POLICY_FORMAT_MAX_STATS) {
                why_set(why, why_cap, "stats count out of range");
                goto fail;
            }
            if ((uint64_t)e->stats_n * 15u > st->limit - st->consumed) {
                why_set(why, why_cap, "stats exceed remaining file size");
                goto fail;
            }
            pol_io_stat_t *stats = p2_alloc(&p2, (size_t)e->stats_n * sizeof(pol_io_stat_t), res, why,
                                            why_cap);
            if (stats == NULL) {
                goto fail;
            }
            e->stats = stats;
            for (uint16_t k = 0; k < e->stats_n; k++) {
                pol_io_stat_t *ss = &stats[k];
                uint8_t id_len;
                if (rd_u8(st, &id_len) != 0) {
                    why_set(why, why_cap, "truncated stat");
                    goto fail;
                }
                if (id_len < 1 || id_len > POLICY_ID_MAX) {
                    why_set(why, why_cap, "invalid stat ID length");
                    goto fail;
                }
                if ((uint64_t)id_len > st->limit - st->consumed) {
                    why_set(why, why_cap, "truncated stat");
                    goto fail;
                }
                uint8_t *id = p2_alloc(&p2, (size_t)id_len + 1u, res, why, why_cap);
                if (id == NULL) {
                    goto fail;
                }
                if (st_read(st, id, id_len) != 0) {
                    why_set(why, why_cap, "truncated stat");
                    goto fail;
                }
                if (memchr(id, 0, id_len) != NULL) {
                    why_set(why, why_cap, "NUL in stat ID");
                    goto fail;
                }
                id[id_len] = 0;
                if (k > 0 && bytes_cmp(stats[k - 1].id.data, stats[k - 1].id.len, id, id_len) >= 0) {
                    why_set(why, why_cap, "stats not strictly sorted by ID or duplicate");
                    goto fail;
                }
                ss->id.data = id;
                ss->id.len = id_len;
                uint32_t ew;
                if (rd_u32(st, &ss->s) != 0 || rd_u32(st, &ss->n) != 0 || rd_u32(st, &ew) != 0) {
                    why_set(why, why_cap, "truncated stat");
                    goto fail;
                }
                if (ss->n == 0 || ss->s > ss->n) {
                    why_set(why, why_cap, "invalid stat counts");
                    goto fail;
                }
                ss->ewma_us = ew;
                ss->ewma_ms = pol_io_ewma_decode(ew);
                uint8_t rl;
                if (rd_u8(st, &rl) != 0) {
                    why_set(why, why_cap, "truncated reason");
                    goto fail;
                }
                if (rl >= POLICY_REASON_MAX) {
                    why_set(why, why_cap, "reason too long");
                    goto fail;
                }
                if ((uint64_t)rl > st->limit - st->consumed) {
                    why_set(why, why_cap, "truncated reason");
                    goto fail;
                }
                char *reason = p2_alloc(&p2, (size_t)rl + 1u, res, why, why_cap);
                if (reason == NULL) {
                    goto fail;
                }
                if (rl > 0) {
                    if (st_read(st, reason, rl) != 0) {
                        why_set(why, why_cap, "truncated reason");
                        goto fail;
                    }
                    if (memchr(reason, 0, rl) != NULL) {
                        why_set(why, why_cap, "NUL in reason");
                        goto fail;
                    }
                }
                reason[rl] = 0;
                ss->reason = reason;
                ss->reason_len = rl;
            }
        }
    }

    remaining = st->limit - st->consumed;
    /* Minimum intro: proto 1 + route_len 1 + host_len 1 + host 1 + tried_n 2. */
    if ((uint64_t)intro_n * 6u > remaining) {
        why_set(why, why_cap, "intro exceeds remaining file size");
        goto fail;
    }
    if (intro_n > 0) {
        pol_io_intro_t *ints = p2_alloc(&p2, (size_t)intro_n * sizeof(pol_io_intro_t), res, why,
                                        why_cap);
        if (ints == NULL) {
            goto fail;
        }
        doc.intro = ints;
        for (uint32_t i = 0; i < intro_n; i++) {
            pol_io_intro_t *it = &ints[i];
            if (rd_u8(st, &it->proto) != 0 || rd_u8(st, &it->route_len) != 0) {
                why_set(why, why_cap, "truncated intro");
                goto fail;
            }
            if (it->proto > 1) {
                why_set(why, why_cap, "invalid intro proto");
                goto fail;
            }
            if (it->route_len > POLICY_TOKEN_MAX) {
                why_set(why, why_cap, "intro route too long");
                goto fail;
            }
            if ((uint64_t)it->route_len > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated intro route");
                goto fail;
            }
            uint8_t *route = p2_alloc(&p2, (size_t)it->route_len + 1u, res, why, why_cap);
            if (route == NULL) {
                goto fail;
            }
            if (it->route_len > 0) {
                if (st_read(st, route, it->route_len) != 0) {
                    why_set(why, why_cap, "truncated intro route");
                    goto fail;
                }
                if (memchr(route, 0, it->route_len) != NULL) {
                    why_set(why, why_cap, "NUL in intro route");
                    goto fail;
                }
            }
            route[it->route_len] = 0;
            it->route = route;
            if (rd_u8(st, &it->host_len) != 0) {
                why_set(why, why_cap, "truncated intro");
                goto fail;
            }
            if (it->host_len < 1 || it->host_len > POLICY_INTRO_HOST_MAX) {
                why_set(why, why_cap, "invalid intro host length");
                goto fail;
            }
            if ((uint64_t)it->host_len > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated intro host");
                goto fail;
            }
            char *host = p2_alloc(&p2, (size_t)it->host_len + 1u, res, why, why_cap);
            if (host == NULL) {
                goto fail;
            }
            if (st_read(st, host, it->host_len) != 0) {
                why_set(why, why_cap, "truncated intro host");
                goto fail;
            }
            if (memchr(host, 0, it->host_len) != NULL) {
                why_set(why, why_cap, "NUL in intro host");
                goto fail;
            }
            host[it->host_len] = 0;
            it->host = host;
            if (rd_u16(st, &it->tried_n) != 0) {
                why_set(why, why_cap, "truncated intro tried");
                goto fail;
            }
            if (it->tried_n > POLICY_MAX_INTRO_IDS) {
                why_set(why, why_cap, "intro tried limit exceeded");
                goto fail;
            }
            if ((uint64_t)it->tried_n * 8u > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated intro tried list");
                goto fail;
            }
            if (it->tried_n > 0) {
                uint64_t *tried = p2_alloc(&p2, (size_t)it->tried_n * sizeof(uint64_t), res, why,
                                           why_cap);
                if (tried == NULL) {
                    goto fail;
                }
                it->tried = tried;
                for (uint16_t k = 0; k < it->tried_n; k++) {
                    if (rd_u64(st, &tried[k]) != 0) {
                        why_set(why, why_cap, "truncated intro tried list");
                        goto fail;
                    }
                    if (k > 0 && tried[k - 1] >= tried[k]) {
                        why_set(why, why_cap, "intro tried not strictly sorted or duplicate");
                        goto fail;
                    }
                }
            }
            if (i > 0 && intro_cmp(&ints[i - 1], it) >= 0) {
                why_set(why, why_cap, "intro not strictly sorted or duplicate key");
                goto fail;
            }
        }
    }

    if (st->consumed != st->limit) {
        why_set(why, why_cap, "trailing bytes before CRC");
        goto fail;
    }
    if (st->short_read) {
        why_set(why, why_cap, "truncated file");
        goto fail;
    }
    if (st->sys_err != 0) {
        why_set(why, why_cap, "read failed (errno=%d)", st->sys_err);
        *res = POL_IO_READ_IO;
        goto fail;
    }
    if (~st->crc != p1->crc) {
        why_set(why, why_cap, "CRC mismatch between passes (file changed)");
        goto fail;
    }

    uint32_t trailer = 0;
    int trc = read_trailer(fd, &trailer);
    if (trc < 0) {
        why_set(why, why_cap, "trailer read failed (errno=%d)", errno);
        *res = POL_IO_READ_IO;
        goto fail;
    }
    if (trc > 0) {
        why_set(why, why_cap, "truncated CRC trailer");
        goto fail;
    }
    if (trailer != p1->crc) {
        why_set(why, why_cap, "CRC trailer changed between passes");
        goto fail;
    }
    if (opts != NULL && opts->hooks != NULL && opts->hooks->after_decode != NULL) {
        opts->hooks->after_decode(opts->hooks->ud);
    }
    int eof = probe_eof_fd(fd);
    if (eof < 0) {
        why_set(why, why_cap, "EOF probe failed (errno=%d)", errno);
        *res = POL_IO_READ_IO;
        goto fail;
    }
    if (eof == 0) {
        why_set(why, why_cap, "trailing bytes after CRC (file changed)");
        goto fail;
    }
    if (!sig_still_same(fd, path, init)) {
        why_set(why, why_cap, "file changed during pass 2");
        goto fail;
    }

    /* Hand staging ownership to out. */
    doc.alloc = alloc;
    doc.pool_head = p2.pool.head;
    doc.pool_total = p2.pool.total;
    doc.pool_cap = p2.pool.cap;
    *out = doc;
    return 0;

fail:
    pool_release(p2.alloc, p2.pool.head);
    memset(out, 0, sizeof *out);
    return -1;
}

/* ------------------------------------------------------------------ */
/* Streaming reader: same two-pass validation, one item staged at a time. */

struct pol_io_stream_prev {
    uint8_t key[POLICY_KEY_MAX];
    size_t key_len;
    uint8_t route[POLICY_TOKEN_MAX + 1];
    uint8_t route_len;
    char host[POLICY_INTRO_HOST_MAX + 1];
    uint8_t host_len;
    uint8_t proto;
};

static void stream_pool_reset(struct pol_io_pool *pool)
{
    pool_release(pool->alloc, pool->head);
    pool->head = NULL;
    pool->total = 0;
    pool->err = 0;
}

static void *stream_pool_alloc(struct pol_io_pool *pool, size_t n, pol_io_read_result_t *res,
                               char *why, size_t why_cap)
{
    void *ptr = pool_alloc(pool, n);
    if (ptr == NULL) {
        if (pool->err == 1) {
            why_set(why, why_cap, "staging cap exceeded");
            *res = POL_IO_READ_TOO_LARGE;
        } else {
            why_set(why, why_cap, "out of memory");
            *res = POL_IO_READ_OOM;
        }
    }
    return ptr;
}

static int stream_sink_error(pol_io_read_result_t *res, char *why, size_t why_cap)
{
    if (why == NULL || why_cap == 0 || why[0] == '\0') {
        why_set(why, why_cap, "policy load rejected by sink");
    }
    *res = POL_IO_READ_SINK;
    return -1;
}

static int decode_pass2_stream(int fd, const char *path, uint64_t body_size,
                               const struct pol_io_hdr *p1, unsigned char *work,
                               const struct pol_io_read_opts *opts, pol_io_alloc_t alloc,
                               size_t staging_cap, const struct pol_io_file_sig *init,
                               const pol_io_stream_ops_t *ops, char *why, size_t why_cap,
                               pol_io_read_result_t *res)
{
    struct pol_io_ioctx *st = (struct pol_io_ioctx *)work;
    if (lseek(fd, 0, SEEK_SET) != 0) {
        why_set(why, why_cap, "lseek failed (errno=%d)", errno);
        *res = POL_IO_READ_IO;
        return -1;
    }
    memset(st, 0, sizeof *st);
    st->fd = fd;
    st->limit = body_size;
    st->crc = 0xFFFFFFFFu;
    st->crc_on = 1;

    struct pol_io_pool pool;
    memset(&pool, 0, sizeof pool);
    pool.alloc = alloc;
    pool.cap = staging_cap;
    *res = POL_IO_READ_BAD;

    struct pol_io_stream_prev *prev = alloc.alloc(alloc.ctx, sizeof *prev);
    if (prev == NULL) {
        why_set(why, why_cap, "out of memory");
        *res = POL_IO_READ_OOM;
        return -1;
    }
    memset(prev, 0, sizeof *prev);

    uint8_t magic[4];
    if (st_read(st, magic, sizeof magic) != 0 ||
        memcmp(magic, FIRC_POLICY_MAGIC, FIRC_POLICY_MAGIC_LEN) != 0) {
        why_set(why, why_cap, "header changed between passes or bad magic");
        goto fail;
    }
    uint16_t version = 0, flags = 0, baseline_n = 0;
    uint8_t token_len = 0;
    uint32_t entries_n = 0, intro_n = 0;
    char token[POLICY_TOKEN_MAX + 1];
    memset(token, 0, sizeof token);
    if (rd_u16(st, &version) != 0 || rd_u16(st, &flags) != 0 || rd_u8(st, &token_len) != 0) {
        why_set(why, why_cap, "truncated header");
        goto fail;
    }
    if (token_len > POLICY_TOKEN_MAX) {
        why_set(why, why_cap, "token too long");
        goto fail;
    }
    if (token_len > 0) {
        if (st_read(st, token, token_len) != 0) {
            why_set(why, why_cap, "truncated token");
            goto fail;
        }
        if (memchr(token, 0, token_len) != NULL) {
            why_set(why, why_cap, "NUL in token");
            goto fail;
        }
    }
    token[token_len] = 0;
    if (version != p1->version || flags != p1->flags || token_len != p1->token_len ||
        memcmp(token, p1->token, p1->token_len) != 0) {
        why_set(why, why_cap, "header changed between passes");
        goto fail;
    }
    if (rd_u16(st, &baseline_n) != 0) {
        why_set(why, why_cap, "truncated header");
        goto fail;
    }
    if (baseline_n > POLICY_MAX_BASELINE) {
        why_set(why, why_cap, "baseline limit exceeded");
        goto fail;
    }
    if (baseline_n != p1->baseline_n) {
        why_set(why, why_cap, "header changed between passes");
        goto fail;
    }
    pol_io_id_t *bl = NULL;
    if (baseline_n > 0) {
        bl = stream_pool_alloc(&pool, (size_t)baseline_n * sizeof *bl, res, why, why_cap);
        if (bl == NULL) {
            goto fail;
        }
        for (uint16_t i = 0; i < baseline_n; i++) {
            uint8_t id_len;
            if (rd_u8(st, &id_len) != 0) {
                why_set(why, why_cap, "truncated baseline");
                goto fail;
            }
            if (id_len < 1 || id_len > POLICY_ID_MAX) {
                why_set(why, why_cap, "invalid baseline ID length");
                goto fail;
            }
            if ((uint64_t)id_len > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated baseline");
                goto fail;
            }
            uint8_t *id = stream_pool_alloc(&pool, (size_t)id_len + 1u, res, why, why_cap);
            if (id == NULL) {
                goto fail;
            }
            if (st_read(st, id, id_len) != 0) {
                why_set(why, why_cap, "truncated baseline");
                goto fail;
            }
            if (memchr(id, 0, id_len) != NULL) {
                why_set(why, why_cap, "NUL in baseline ID");
                goto fail;
            }
            id[id_len] = 0;
            if (i > 0 && bytes_cmp(bl[i - 1].data, bl[i - 1].len, id, id_len) >= 0) {
                why_set(why, why_cap, "baseline IDs not strictly sorted or duplicate");
                goto fail;
            }
            bl[i].data = id;
            bl[i].len = id_len;
        }
    }
    if (rd_u32(st, &entries_n) != 0 || rd_u32(st, &intro_n) != 0) {
        why_set(why, why_cap, "truncated header");
        goto fail;
    }
    if (entries_n > POLICY_MAX_ENTRIES || intro_n > POLICY_MAX_INTRO_KEYS) {
        why_set(why, why_cap, "header counts exceed limits");
        goto fail;
    }
    if (entries_n != p1->entries_n || intro_n != p1->intro_n) {
        why_set(why, why_cap, "header changed between passes");
        goto fail;
    }
    if (ops->header != NULL &&
        ops->header(ops->ud, token, flags, bl, baseline_n, entries_n, intro_n, why, why_cap) != 0) {
        (void)stream_sink_error(res, why, why_cap);
        goto fail;
    }
    stream_pool_reset(&pool);

    uint64_t remaining = st->limit - st->consumed;
    if ((uint64_t)entries_n * 42u > remaining) {
        why_set(why, why_cap, "entries exceed remaining file size");
        goto fail;
    }
    for (uint32_t i = 0; i < entries_n; i++) {
        pol_io_entry_t *e = stream_pool_alloc(&pool, sizeof *e, res, why, why_cap);
        if (e == NULL) {
            goto fail;
        }
        uint16_t key_len;
        if (rd_u16(st, &key_len) != 0) {
            why_set(why, why_cap, "truncated entry");
            goto fail;
        }
        if (key_len < 1 || key_len > POLICY_KEY_MAX) {
            why_set(why, why_cap, "invalid key length");
            goto fail;
        }
        if ((uint64_t)key_len > st->limit - st->consumed) {
            why_set(why, why_cap, "truncated key");
            goto fail;
        }
        char *key = stream_pool_alloc(&pool, (size_t)key_len + 1u, res, why, why_cap);
        if (key == NULL) {
            goto fail;
        }
        if (st_read(st, key, key_len) != 0) {
            why_set(why, why_cap, "truncated key");
            goto fail;
        }
        if (memchr(key, 0, key_len) != NULL) {
            why_set(why, why_cap, "NUL in key");
            goto fail;
        }
        key[key_len] = 0;
        if (i > 0 && bytes_cmp(prev->key, prev->key_len, (const uint8_t *)key, key_len) >= 0) {
            why_set(why, why_cap, "entries not strictly sorted or duplicate key");
            goto fail;
        }
        memcpy(prev->key, key, key_len);
        prev->key_len = key_len;
        e->key = key;
        e->key_len = key_len;
        if (rd_u64(st, &e->updated) != 0 || rd_u64(st, &e->switched) != 0) {
            why_set(why, why_cap, "truncated entry");
            goto fail;
        }
        if (rd_u8(st, &e->hosts_n) != 0) {
            why_set(why, why_cap, "truncated entry");
            goto fail;
        }
        if (e->hosts_n > POLICY_HOSTS_MAX) {
            why_set(why, why_cap, "hosts limit exceeded");
            goto fail;
        }
        for (uint8_t hi = 0; hi < e->hosts_n; hi++) {
            uint8_t hl;
            if (rd_u8(st, &hl) != 0) {
                why_set(why, why_cap, "truncated host");
                goto fail;
            }
            if (hl < 1 || hl > POLICY_HOSTKEY_MAX) {
                why_set(why, why_cap, "invalid host length");
                goto fail;
            }
            if ((uint64_t)hl > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated host");
                goto fail;
            }
            char *host = stream_pool_alloc(&pool, (size_t)hl + 1u, res, why, why_cap);
            if (host == NULL) {
                goto fail;
            }
            if (st_read(st, host, hl) != 0) {
                why_set(why, why_cap, "truncated host");
                goto fail;
            }
            if (memchr(host, 0, hl) != NULL) {
                why_set(why, why_cap, "NUL in host");
                goto fail;
            }
            host[hl] = 0;
            for (uint8_t k = 0; k < hi; k++) {
                if (e->host_len[k] == hl && memcmp(e->hosts[k], host, hl) == 0) {
                    why_set(why, why_cap, "duplicate host");
                    goto fail;
                }
            }
            e->hosts[hi] = host;
            e->host_len[hi] = hl;
        }
        if (rd_u16(st, &e->stats_n) != 0) {
            why_set(why, why_cap, "truncated entry");
            goto fail;
        }
        if (e->stats_n < 1 || e->stats_n > POLICY_FORMAT_MAX_STATS) {
            why_set(why, why_cap, "stats count out of range");
            goto fail;
        }
        if ((uint64_t)e->stats_n * 15u > st->limit - st->consumed) {
            why_set(why, why_cap, "stats exceed remaining file size");
            goto fail;
        }
        pol_io_stat_t *stats = stream_pool_alloc(&pool, (size_t)e->stats_n * sizeof(pol_io_stat_t),
                                                 res, why, why_cap);
        if (stats == NULL) {
            goto fail;
        }
        e->stats = stats;
        for (uint16_t k = 0; k < e->stats_n; k++) {
            pol_io_stat_t *ss = &stats[k];
            uint8_t id_len;
            if (rd_u8(st, &id_len) != 0) {
                why_set(why, why_cap, "truncated stat");
                goto fail;
            }
            if (id_len < 1 || id_len > POLICY_ID_MAX) {
                why_set(why, why_cap, "invalid stat ID length");
                goto fail;
            }
            if ((uint64_t)id_len > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated stat");
                goto fail;
            }
            uint8_t *id = stream_pool_alloc(&pool, (size_t)id_len + 1u, res, why, why_cap);
            if (id == NULL) {
                goto fail;
            }
            if (st_read(st, id, id_len) != 0) {
                why_set(why, why_cap, "truncated stat");
                goto fail;
            }
            if (memchr(id, 0, id_len) != NULL) {
                why_set(why, why_cap, "NUL in stat ID");
                goto fail;
            }
            id[id_len] = 0;
            if (k > 0 && bytes_cmp(stats[k - 1].id.data, stats[k - 1].id.len, id, id_len) >= 0) {
                why_set(why, why_cap, "stats not strictly sorted by ID or duplicate");
                goto fail;
            }
            ss->id.data = id;
            ss->id.len = id_len;
            uint32_t ew;
            if (rd_u32(st, &ss->s) != 0 || rd_u32(st, &ss->n) != 0 || rd_u32(st, &ew) != 0) {
                why_set(why, why_cap, "truncated stat");
                goto fail;
            }
            if (ss->n == 0 || ss->s > ss->n) {
                why_set(why, why_cap, "invalid stat counts");
                goto fail;
            }
            ss->ewma_us = ew;
            ss->ewma_ms = pol_io_ewma_decode(ew);
            uint8_t rl;
            if (rd_u8(st, &rl) != 0) {
                why_set(why, why_cap, "truncated reason");
                goto fail;
            }
            if (rl >= POLICY_REASON_MAX) {
                why_set(why, why_cap, "reason too long");
                goto fail;
            }
            if ((uint64_t)rl > st->limit - st->consumed) {
                why_set(why, why_cap, "truncated reason");
                goto fail;
            }
            char *reason = stream_pool_alloc(&pool, (size_t)rl + 1u, res, why, why_cap);
            if (reason == NULL) {
                goto fail;
            }
            if (rl > 0) {
                if (st_read(st, reason, rl) != 0) {
                    why_set(why, why_cap, "truncated reason");
                    goto fail;
                }
                if (memchr(reason, 0, rl) != NULL) {
                    why_set(why, why_cap, "NUL in reason");
                    goto fail;
                }
            }
            reason[rl] = 0;
            ss->reason = reason;
            ss->reason_len = rl;
        }
        if (ops->entry != NULL && ops->entry(ops->ud, e, why, why_cap) != 0) {
            (void)stream_sink_error(res, why, why_cap);
            goto fail;
        }
        stream_pool_reset(&pool);
    }

    remaining = st->limit - st->consumed;
    if ((uint64_t)intro_n * 6u > remaining) {
        why_set(why, why_cap, "intro exceeds remaining file size");
        goto fail;
    }
    for (uint32_t i = 0; i < intro_n; i++) {
        pol_io_intro_t *it = stream_pool_alloc(&pool, sizeof *it, res, why, why_cap);
        if (it == NULL) {
            goto fail;
        }
        if (rd_u8(st, &it->proto) != 0 || rd_u8(st, &it->route_len) != 0) {
            why_set(why, why_cap, "truncated intro");
            goto fail;
        }
        if (it->proto > 1) {
            why_set(why, why_cap, "invalid intro proto");
            goto fail;
        }
        if (it->route_len > POLICY_TOKEN_MAX) {
            why_set(why, why_cap, "intro route too long");
            goto fail;
        }
        if ((uint64_t)it->route_len > st->limit - st->consumed) {
            why_set(why, why_cap, "truncated intro route");
            goto fail;
        }
        uint8_t *route = stream_pool_alloc(&pool, (size_t)it->route_len + 1u, res, why, why_cap);
        if (route == NULL) {
            goto fail;
        }
        if (it->route_len > 0) {
            if (st_read(st, route, it->route_len) != 0) {
                why_set(why, why_cap, "truncated intro route");
                goto fail;
            }
            if (memchr(route, 0, it->route_len) != NULL) {
                why_set(why, why_cap, "NUL in intro route");
                goto fail;
            }
        }
        route[it->route_len] = 0;
        it->route = route;
        if (rd_u8(st, &it->host_len) != 0) {
            why_set(why, why_cap, "truncated intro");
            goto fail;
        }
        if (it->host_len < 1 || it->host_len > POLICY_INTRO_HOST_MAX) {
            why_set(why, why_cap, "invalid intro host length");
            goto fail;
        }
        if ((uint64_t)it->host_len > st->limit - st->consumed) {
            why_set(why, why_cap, "truncated intro host");
            goto fail;
        }
        char *host = stream_pool_alloc(&pool, (size_t)it->host_len + 1u, res, why, why_cap);
        if (host == NULL) {
            goto fail;
        }
        if (st_read(st, host, it->host_len) != 0) {
            why_set(why, why_cap, "truncated intro host");
            goto fail;
        }
        if (memchr(host, 0, it->host_len) != NULL) {
            why_set(why, why_cap, "NUL in intro host");
            goto fail;
        }
        host[it->host_len] = 0;
        it->host = host;
        if (rd_u16(st, &it->tried_n) != 0) {
            why_set(why, why_cap, "truncated intro tried");
            goto fail;
        }
        if (it->tried_n > POLICY_MAX_INTRO_IDS) {
            why_set(why, why_cap, "intro tried limit exceeded");
            goto fail;
        }
        if ((uint64_t)it->tried_n * 8u > st->limit - st->consumed) {
            why_set(why, why_cap, "truncated intro tried list");
            goto fail;
        }
        if (it->tried_n > 0) {
            uint64_t *tried = stream_pool_alloc(&pool, (size_t)it->tried_n * sizeof(uint64_t), res,
                                                why, why_cap);
            if (tried == NULL) {
                goto fail;
            }
            it->tried = tried;
            for (uint16_t k = 0; k < it->tried_n; k++) {
                if (rd_u64(st, &tried[k]) != 0) {
                    why_set(why, why_cap, "truncated intro tried list");
                    goto fail;
                }
                if (k > 0 && tried[k - 1] >= tried[k]) {
                    why_set(why, why_cap, "intro tried not strictly sorted or duplicate");
                    goto fail;
                }
            }
        }
        if (i > 0) {
            pol_io_intro_t pv;
            memset(&pv, 0, sizeof pv);
            pv.proto = prev->proto;
            pv.route = prev->route;
            pv.route_len = prev->route_len;
            pv.host = prev->host;
            pv.host_len = prev->host_len;
            if (intro_cmp(&pv, it) >= 0) {
                why_set(why, why_cap, "intro not strictly sorted or duplicate key");
                goto fail;
            }
        }
        prev->proto = it->proto;
        prev->route_len = it->route_len;
        memset(prev->route, 0, sizeof prev->route);
        if (it->route_len > 0) {
            memcpy(prev->route, it->route, it->route_len);
        }
        prev->host_len = it->host_len;
        memcpy(prev->host, it->host, it->host_len);
        prev->host[it->host_len] = 0;
        if (ops->intro != NULL && ops->intro(ops->ud, it, why, why_cap) != 0) {
            (void)stream_sink_error(res, why, why_cap);
            goto fail;
        }
        stream_pool_reset(&pool);
    }

    if (st->consumed != st->limit) {
        why_set(why, why_cap, "trailing bytes before CRC");
        goto fail;
    }
    if (st->short_read) {
        why_set(why, why_cap, "truncated file");
        goto fail;
    }
    if (st->sys_err != 0) {
        why_set(why, why_cap, "read failed (errno=%d)", st->sys_err);
        *res = POL_IO_READ_IO;
        goto fail;
    }
    if (~st->crc != p1->crc) {
        why_set(why, why_cap, "CRC mismatch between passes (file changed)");
        goto fail;
    }
    uint32_t trailer = 0;
    int trc = read_trailer(fd, &trailer);
    if (trc < 0) {
        why_set(why, why_cap, "trailer read failed (errno=%d)", errno);
        *res = POL_IO_READ_IO;
        goto fail;
    }
    if (trc > 0) {
        why_set(why, why_cap, "truncated CRC trailer");
        goto fail;
    }
    if (trailer != p1->crc) {
        why_set(why, why_cap, "CRC trailer changed between passes");
        goto fail;
    }
    if (opts != NULL && opts->hooks != NULL && opts->hooks->after_decode != NULL) {
        opts->hooks->after_decode(opts->hooks->ud);
    }
    int eof = probe_eof_fd(fd);
    if (eof < 0) {
        why_set(why, why_cap, "EOF probe failed (errno=%d)", errno);
        *res = POL_IO_READ_IO;
        goto fail;
    }
    if (eof == 0) {
        why_set(why, why_cap, "trailing bytes after CRC (file changed)");
        goto fail;
    }
    if (!sig_still_same(fd, path, init)) {
        why_set(why, why_cap, "file changed during pass 2");
        goto fail;
    }
    if (ops->finish != NULL && ops->finish(ops->ud, why, why_cap) != 0) {
        if (why == NULL || why_cap == 0 || why[0] == '\0') {
            why_set(why, why_cap, "policy load rejected by sink");
        }
        *res = POL_IO_READ_SINK;
        goto fail;
    }
    stream_pool_reset(&pool);
    alloc.free(alloc.ctx, prev);
    return 0;

fail:
    if (*res == POL_IO_READ_SINK && (why == NULL || why_cap == 0 || why[0] == '\0')) {
        why_set(why, why_cap, "policy load rejected by sink");
    }
    stream_pool_reset(&pool);
    alloc.free(alloc.ctx, prev);
    return -1;
}

pol_io_read_result_t pol_io_read_stream_file(const char *path, const pol_io_read_opts_t *opts,
                                             const pol_io_stream_ops_t *ops, char *why,
                                             size_t why_cap)
{
    why_clear(why, why_cap);
    if (path == NULL || path[0] == '\0' || ops == NULL) {
        why_set(why, why_cap, "invalid arguments");
        return POL_IO_READ_INVAL;
    }
    pol_io_alloc_t alloc = resolve_alloc(opts != NULL ? opts->alloc : NULL);
    size_t staging_cap = (opts != NULL && opts->staging_cap != 0) ? opts->staging_cap : POLICY_IO_STAGING_CAP;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (e == ENOENT || e == ENOTDIR) {
            why_set(why, why_cap, "file missing");
            return POL_IO_READ_MISSING;
        }
        why_set(why, why_cap, "open failed (errno=%d)", e);
        return POL_IO_READ_IO;
    }
    struct stat st0;
    if (fstat(fd, &st0) != 0) {
        why_set(why, why_cap, "fstat failed (errno=%d)", errno);
        (void)close(fd);
        return POL_IO_READ_IO;
    }
    if (!S_ISREG(st0.st_mode)) {
        why_set(why, why_cap, "not a regular file");
        (void)close(fd);
        return POL_IO_READ_BAD;
    }
    if (st0.st_size < (off_t)(FIRC_POLICY_TOMBSTONE_FILE_SIZE)) {
        why_set(why, why_cap, "file too short");
        (void)close(fd);
        return POL_IO_READ_BAD;
    }
    if ((uint64_t)st0.st_size > (uint64_t)POLICY_FILE_MAX) {
        why_set(why, why_cap, "file exceeds POLICY_FILE_MAX");
        (void)close(fd);
        return POL_IO_READ_TOO_LARGE;
    }
    struct pol_io_file_sig init;
    sig_from_stat(&st0, &init);
    if (!sig_still_same(fd, path, &init)) {
        why_set(why, why_cap, "file changed while opening");
        (void)close(fd);
        return POL_IO_READ_BAD;
    }
    uint64_t file_size = (uint64_t)st0.st_size;
    uint64_t body_size = file_size - 4u;
    struct pol_io_ioctx *io = alloc.alloc(alloc.ctx, sizeof *io);
    if (io == NULL) {
        why_set(why, why_cap, "out of memory");
        (void)close(fd);
        return POL_IO_READ_OOM;
    }
    memset(io, 0, sizeof *io);
    io->fd = fd;
    io->limit = body_size;
    io->crc = 0xFFFFFFFFu;
    io->crc_on = 1;

    struct pol_io_hdr hdr;
    memset(&hdr, 0, sizeof hdr);
    pol_io_read_result_t res = POL_IO_READ_BAD;
    if (parse_header_p1(io, &hdr, why, why_cap) != 0) {
        goto out;
    }
    if (st_drain(io) != 0) {
        if (io->sys_err != 0) {
            why_set(why, why_cap, "read failed (errno=%d)", io->sys_err);
            res = POL_IO_READ_IO;
        } else {
            why_set(why, why_cap, "short read (file changed or truncated)");
            res = POL_IO_READ_BAD;
        }
        goto out;
    }
    uint32_t computed = ~io->crc;
    uint32_t trailer = 0;
    int trc = read_trailer(fd, &trailer);
    if (trc < 0) {
        why_set(why, why_cap, "trailer read failed (errno=%d)", errno);
        res = POL_IO_READ_IO;
        goto out;
    }
    if (trc > 0) {
        why_set(why, why_cap, "truncated CRC trailer");
        res = POL_IO_READ_BAD;
        goto out;
    }
    if (trailer != computed) {
        why_set(why, why_cap, "CRC mismatch");
        res = POL_IO_READ_BAD;
        goto out;
    }
    int eof = probe_eof_fd(fd);
    if (eof < 0) {
        why_set(why, why_cap, "EOF probe failed (errno=%d)", errno);
        res = POL_IO_READ_IO;
        goto out;
    }
    if (eof == 0) {
        why_set(why, why_cap, "file grew during read");
        res = POL_IO_READ_BAD;
        goto out;
    }
    if (!sig_still_same(fd, path, &init)) {
        why_set(why, why_cap, "file changed during pass 1");
        res = POL_IO_READ_BAD;
        goto out;
    }
    hdr.crc = computed;
    if (opts != NULL && opts->hooks != NULL && opts->hooks->between_passes != NULL) {
        opts->hooks->between_passes(opts->hooks->ud);
    }
    if (decode_pass2_stream(fd, path, body_size, &hdr, (unsigned char *)io, opts, alloc, staging_cap,
                            &init, ops, why, why_cap, &res) == 0) {
        res = POL_IO_READ_OK;
    }
out:
    alloc.free(alloc.ctx, io);
    (void)close(fd);
    return res;
}

pol_io_read_result_t pol_io_read_file(const char *path, const pol_io_read_opts_t *opts,
                                      pol_io_doc_t *out, char *why, size_t why_cap)
{
    if (out != NULL) {
        memset(out, 0, sizeof *out);
    }
    why_clear(why, why_cap);
    if (out == NULL || path == NULL || path[0] == '\0') {
        why_set(why, why_cap, "invalid arguments");
        return POL_IO_READ_INVAL;
    }
    pol_io_alloc_t alloc = resolve_alloc(opts != NULL ? opts->alloc : NULL);
    size_t staging_cap = (opts != NULL && opts->staging_cap != 0) ? opts->staging_cap : POLICY_IO_STAGING_CAP;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        if (e == ENOENT || e == ENOTDIR) {
            why_set(why, why_cap, "file missing");
            return POL_IO_READ_MISSING;
        }
        why_set(why, why_cap, "open failed (errno=%d)", e);
        return POL_IO_READ_IO;
    }

    struct stat st0;
    if (fstat(fd, &st0) != 0) {
        why_set(why, why_cap, "fstat failed (errno=%d)", errno);
        (void)close(fd);
        return POL_IO_READ_IO;
    }
    if (!S_ISREG(st0.st_mode)) {
        why_set(why, why_cap, "not a regular file");
        (void)close(fd);
        return POL_IO_READ_BAD;
    }
    if (st0.st_size < (off_t)(FIRC_POLICY_TOMBSTONE_FILE_SIZE)) {
        why_set(why, why_cap, "file too short");
        (void)close(fd);
        return POL_IO_READ_BAD;
    }
    if ((uint64_t)st0.st_size > (uint64_t)POLICY_FILE_MAX) {
        why_set(why, why_cap, "file exceeds POLICY_FILE_MAX");
        (void)close(fd);
        return POL_IO_READ_TOO_LARGE;
    }
    struct pol_io_file_sig init;
    sig_from_stat(&st0, &init);
    if (!sig_still_same(fd, path, &init)) {
        why_set(why, why_cap, "file changed while opening");
        (void)close(fd);
        return POL_IO_READ_BAD;
    }
    uint64_t file_size = (uint64_t)st0.st_size;
    uint64_t body_size = file_size - 4u;

    struct pol_io_ioctx *io = alloc.alloc(alloc.ctx, sizeof *io);
    if (io == NULL) {
        why_set(why, why_cap, "out of memory");
        (void)close(fd);
        return POL_IO_READ_OOM;
    }
    memset(io, 0, sizeof *io);
    io->fd = fd;
    io->limit = body_size;
    io->crc = 0xFFFFFFFFu;
    io->crc_on = 1;

    struct pol_io_hdr hdr;
    memset(&hdr, 0, sizeof hdr);
    pol_io_read_result_t res = POL_IO_READ_BAD;

    /* Pass 1: header + whole-file CRC + size/stat checks. */
    if (parse_header_p1(io, &hdr, why, why_cap) != 0) {
        goto out;
    }
    if (st_drain(io) != 0) {
        if (io->sys_err != 0) {
            why_set(why, why_cap, "read failed (errno=%d)", io->sys_err);
            res = POL_IO_READ_IO;
        } else {
            why_set(why, why_cap, "short read (file changed or truncated)");
            res = POL_IO_READ_BAD;
        }
        goto out;
    }
    uint32_t computed = ~io->crc;
    uint32_t trailer = 0;
    int trc = read_trailer(fd, &trailer);
    if (trc < 0) {
        why_set(why, why_cap, "trailer read failed (errno=%d)", errno);
        res = POL_IO_READ_IO;
        goto out;
    }
    if (trc > 0) {
        why_set(why, why_cap, "truncated CRC trailer");
        res = POL_IO_READ_BAD;
        goto out;
    }
    if (trailer != computed) {
        why_set(why, why_cap, "CRC mismatch");
        res = POL_IO_READ_BAD;
        goto out;
    }
    int eof = probe_eof_fd(fd);
    if (eof < 0) {
        why_set(why, why_cap, "EOF probe failed (errno=%d)", errno);
        res = POL_IO_READ_IO;
        goto out;
    }
    if (eof == 0) {
        why_set(why, why_cap, "file grew during read");
        res = POL_IO_READ_BAD;
        goto out;
    }
    if (!sig_still_same(fd, path, &init)) {
        why_set(why, why_cap, "file changed during pass 1");
        res = POL_IO_READ_BAD;
        goto out;
    }
    hdr.crc = computed;
    if (opts != NULL && opts->hooks != NULL && opts->hooks->between_passes != NULL) {
        opts->hooks->between_passes(opts->hooks->ud);
    }

    /* Pass 2: structural decode into bounded staging. */
    if (decode_pass2(fd, path, body_size, &hdr, (unsigned char *)io, opts, alloc, staging_cap, &init,
                     out, why, why_cap, &res) == 0) {
        res = POL_IO_READ_OK;
    }

out:
    alloc.free(alloc.ctx, io);
    (void)close(fd);
    return res;
}

/* ------------------------------------------------------------------ */
/* Optional unknown-ID filter helper.                                  */

void pol_io_doc_filter_unknown(pol_io_doc_t *doc, pol_io_id_known_fn known, void *ud,
                               pol_io_filter_diag_t *diag)
{
    if (doc == NULL) {
        return;
    }
    if (diag != NULL) {
        memset(diag, 0, sizeof *diag);
    }
    if (known == NULL) {
        return;
    }
    size_t kept_bl = 0;
    for (uint16_t i = 0; i < doc->baseline_n; i++) {
        if (known(ud, doc->baseline[i].data, doc->baseline[i].len)) {
            doc->baseline[kept_bl++] = doc->baseline[i];
        } else if (diag != NULL) {
            diag->baseline_dropped++;
        }
    }
    doc->baseline_n = (uint16_t)kept_bl;

    size_t kept_entries = 0;
    for (uint32_t i = 0; i < doc->entries_n; i++) {
        pol_io_entry_t *e = &doc->entries[i];
        size_t kept_stats = 0;
        for (uint16_t k = 0; k < e->stats_n; k++) {
            if (known(ud, e->stats[k].id.data, e->stats[k].id.len)) {
                if (kept_stats != k) {
                    e->stats[kept_stats] = e->stats[k];
                }
                kept_stats++;
            } else if (diag != NULL) {
                diag->stats_dropped++;
            }
        }
        e->stats_n = (uint16_t)kept_stats;
        if (kept_stats == 0) {
            if (diag != NULL) {
                diag->entries_dropped++;
            }
            continue;
        }
        if (kept_entries != i) {
            doc->entries[kept_entries] = *e;
        }
        kept_entries++;
    }
    doc->entries_n = (uint32_t)kept_entries;
}

/* ------------------------------------------------------------------ */
/* Bounded COW saver thread.                                           */

struct pol_io_saver {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t th;
    int started;
    int joining;
    int joined;
    int thread_exited;
    int stopping;
    int final_requested;
    int final_done;
    firc_policy_io_result_t final_result;
    int final_errno;
    char final_why[160];

    pol_io_snapshot_ops_t snaps;
    pol_io_saver_fs_t fs;

    char path[POLICY_IO_PATH_MAX];
    char tmp_path[POLICY_IO_PATH_MAX + 64];
    uint8_t io[POLICY_IO_BUF];

    uint32_t save_interval_ms;
    size_t snapshot_cap;
    size_t stack_bytes_observed;

    unsigned long req_seq;
    unsigned long force_seq;
    unsigned long cancel_seq;
    int dirty_pending;
    int force_pending;
    int in_flight;
    uint64_t clear_barrier;
    int barrier_done;
    firc_policy_io_result_t barrier_result;
    int barrier_errno;
    char barrier_why[160];

    int have_result;
    uint64_t result_gen;
    firc_policy_io_result_t result_status;
    int result_errno;
    char result_why[160];
    uint64_t durable_gen;
    uint64_t last_ok_ms;
    uint64_t retry_not_before_ms;

    uint64_t attempts_done;
    int initial_pending;
    int initial_done;
    firc_policy_io_result_t initial_result;
    uint64_t initial_gen;
    int initial_errno;
    char initial_why[160];
};

static int saver_sys_open(void *ud, const char *path, int flags, mode_t mode)
{
    (void)ud;
    return open(path, flags, mode);
}

static ssize_t saver_sys_write(void *ud, int fd, const void *buf, size_t n)
{
    (void)ud;
    return write(fd, buf, n);
}

static int saver_sys_fsync(void *ud, int fd)
{
    (void)ud;
    return fsync(fd);
}

static int saver_sys_close(void *ud, int fd)
{
    (void)ud;
    return close(fd);
}

static int saver_sys_rename(void *ud, const char *from, const char *to)
{
    (void)ud;
    return rename(from, to);
}

static int saver_sys_unlink(void *ud, const char *path)
{
    (void)ud;
    return unlink(path);
}

static const pol_io_saver_fs_t saver_sys_fs = {
    .ud = NULL,
    .open = saver_sys_open,
    .write = saver_sys_write,
    .fsync = saver_sys_fsync,
    .close = saver_sys_close,
    .rename = saver_sys_rename,
    .unlink = saver_sys_unlink,
};

struct saver_emit_ctx {
    pol_io_saver_t *s;
    int fd;
    size_t len;
    uint64_t written;
    uint64_t snap_gen;
    unsigned long cancel_seq;
    int failed;
    int aborted;
    int barrier_stale;
    int err_no;
    char why[160];
};

struct saver_attempt_result {
    firc_policy_io_result_t res;
    int discarded;
    int err_no;
    char why[160];
};

static int saver_should_abort(pol_io_saver_t *s, struct saver_emit_ctx *c)
{
    pthread_mutex_lock(&s->mu);
    int stale = !(c->snap_gen >= s->clear_barrier);
    int canceled = s->cancel_seq != c->cancel_seq;
    pthread_mutex_unlock(&s->mu);
    if (stale) {
        c->aborted = 1;
        c->barrier_stale = 1;
        c->err_no = ECANCELED;
        why_set(c->why, sizeof c->why, "save discarded: clear barrier raised");
        errno = ECANCELED;
        return 1;
    }
    if (canceled) {
        c->aborted = 1;
        c->err_no = ECANCELED;
        why_set(c->why, sizeof c->why, "save canceled (snapshot cap pressure)");
        errno = ECANCELED;
        return 1;
    }
    return 0;
}

static int saver_flush_buf(pol_io_saver_t *s, struct saver_emit_ctx *c)
{
    if (c->len == 0) {
        return 0;
    }
    if (c->failed || c->aborted) {
        return -1;
    }
    if (saver_should_abort(s, c)) {
        return -1;
    }
    size_t off = 0;
    while (off < c->len) {
        ssize_t w = s->fs.write(s->fs.ud, c->fd, s->io + off, c->len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            c->failed = 1;
            c->err_no = errno != 0 ? errno : EIO;
            why_set(c->why, sizeof c->why, "temp write failed (errno=%d)", c->err_no);
            return -1;
        }
        if (w == 0 || (size_t)w > c->len - off) {
            c->failed = 1;
            c->err_no = EIO;
            why_set(c->why, sizeof c->why, "temp write returned %s", w == 0 ? "0" : "too much");
            return -1;
        }
        off += (size_t)w;
        c->written += (uint64_t)w;
    }
    c->len = 0;
    return 0;
}

static int saver_emit_cb(void *ctx, const uint8_t *data, size_t len)
{
    struct saver_emit_ctx *c = ctx;
    pol_io_saver_t *s = c->s;
    if (c->failed || c->aborted) {
        errno = c->err_no != 0 ? c->err_no : EIO;
        return -1;
    }
    if ((uint64_t)len > (uint64_t)POLICY_FILE_MAX - c->written - (uint64_t)c->len) {
        c->failed = 1;
        c->err_no = EFBIG;
        why_set(c->why, sizeof c->why, "encoded file exceeds POLICY_FILE_MAX");
        errno = EFBIG;
        return -1;
    }
    while (len > 0) {
        size_t room = POLICY_IO_BUF - c->len;
        if (room == 0) {
            if (saver_flush_buf(s, c) != 0) {
                errno = c->err_no != 0 ? c->err_no : EIO;
                return -1;
            }
            room = POLICY_IO_BUF;
        }
        size_t take = len < room ? len : room;
        memcpy(s->io + c->len, data, take);
        c->len += take;
        data += take;
        len -= take;
        if (c->len == POLICY_IO_BUF) {
            if (saver_flush_buf(s, c) != 0) {
                errno = c->err_no != 0 ? c->err_no : EIO;
                return -1;
            }
        }
    }
    return 0;
}

static void saver_unlink_tmp(pol_io_saver_t *s)
{
    if (s->tmp_path[0] != '\0') {
        (void)s->fs.unlink(s->fs.ud, s->tmp_path);
    }
}

static struct saver_attempt_result saver_write_snapshot(pol_io_saver_t *s, pol_io_snapshot_t *snap,
                                                        uint64_t gen)
{
    struct saver_attempt_result out;
    memset(&out, 0, sizeof out);
    out.res = FIRC_POLICY_IO_FAILED;

    pthread_mutex_lock(&s->mu);
    uint64_t barrier = s->clear_barrier;
    unsigned long cancel_seq = s->cancel_seq;
    pthread_mutex_unlock(&s->mu);
    if (!(gen >= barrier)) {
        out.discarded = 1;
        out.err_no = ECANCELED;
        why_set(out.why, sizeof out.why, "stale snapshot below clear barrier");
        return out;
    }

    int tn = snprintf(s->tmp_path, sizeof s->tmp_path, "%s.tmp.%ld.%lu", s->path, (long)getpid(),
                      policy_tid());
    if (tn < 0 || (size_t)tn >= sizeof s->tmp_path) {
        s->tmp_path[0] = '\0';
        out.err_no = EINVAL;
        why_set(out.why, sizeof out.why, "temp path too long");
        return out;
    }
    int fd = s->fs.open(s->fs.ud, s->tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, (mode_t)0600);
    if (fd < 0) {
        int e = errno != 0 ? errno : EIO;
        s->tmp_path[0] = '\0';
        out.err_no = e;
        why_set(out.why, sizeof out.why, "temp open failed (errno=%d)", e);
        return out;
    }
    struct saver_emit_ctx c;
    memset(&c, 0, sizeof c);
    c.s = s;
    c.fd = fd;
    c.snap_gen = gen;
    c.cancel_seq = cancel_seq;

    if (saver_should_abort(s, &c)) {
        (void)s->fs.close(s->fs.ud, fd);
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.discarded = c.barrier_stale;
        out.err_no = c.err_no;
        why_set(out.why, sizeof out.why, "%s", c.why);
        return out;
    }

    pol_io_writer_t w;
    pol_io_writer_init(&w, saver_emit_cb, &c);
    int erc = s->snaps.encode(s->snaps.ctx, snap, &w);
    if (erc != 0 || w.failed || !w.finished) {
        int e;
        if (c.aborted) {
            e = c.err_no != 0 ? c.err_no : ECANCELED;
            why_set(out.why, sizeof out.why, "%s", c.why);
        } else if (w.over_limit || errno == EFBIG) {
            e = EFBIG;
            why_set(out.why, sizeof out.why, "encoded file exceeds POLICY_FILE_MAX");
        } else if (erc != 0) {
            e = w.emit_errno != 0 ? w.emit_errno : EIO;
            why_set(out.why, sizeof out.why, "snapshot encode failed");
        } else {
            e = EIO;
            why_set(out.why, sizeof out.why, "snapshot encode did not finish stream");
        }
        (void)s->fs.close(s->fs.ud, fd);
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.discarded = c.aborted && c.barrier_stale;
        out.err_no = e;
        return out;
    }
    if (saver_flush_buf(s, &c) != 0) {
        int e = c.err_no != 0 ? c.err_no : EIO;
        if (c.aborted) {
            why_set(out.why, sizeof out.why, "%s", c.why);
        } else {
            why_set(out.why, sizeof out.why, "%s", c.why[0] != '\0' ? c.why : "temp write failed");
        }
        (void)s->fs.close(s->fs.ud, fd);
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.discarded = c.aborted && c.barrier_stale;
        out.err_no = e;
        return out;
    }
    if (c.written == 0 || c.written > (uint64_t)POLICY_FILE_MAX || c.written != w.total) {
        (void)s->fs.close(s->fs.ud, fd);
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.err_no = EIO;
        why_set(out.why, sizeof out.why, "size check failed before rename");
        return out;
    }
    if (saver_should_abort(s, &c)) {
        (void)s->fs.close(s->fs.ud, fd);
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.discarded = c.barrier_stale;
        out.err_no = c.err_no;
        why_set(out.why, sizeof out.why, "%s", c.why);
        return out;
    }
    int rc;
    do {
        rc = s->fs.fsync(s->fs.ud, fd);
    } while (rc != 0 && errno == EINTR);
    if (rc != 0) {
        int e = errno != 0 ? errno : EIO;
        (void)s->fs.close(s->fs.ud, fd);
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.err_no = e;
        why_set(out.why, sizeof out.why, "temp fsync failed (errno=%d)", e);
        return out;
    }
    if (s->fs.close(s->fs.ud, fd) != 0) {
        int e = errno != 0 ? errno : EIO;
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.err_no = e;
        why_set(out.why, sizeof out.why, "temp close failed (errno=%d)", e);
        return out;
    }
    if (saver_should_abort(s, &c)) {
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.discarded = c.barrier_stale;
        out.err_no = c.err_no;
        why_set(out.why, sizeof out.why, "%s", c.why);
        return out;
    }
    if (s->fs.rename(s->fs.ud, s->tmp_path, s->path) != 0) {
        int e = errno != 0 ? errno : EIO;
        saver_unlink_tmp(s);
        s->tmp_path[0] = '\0';
        out.err_no = e;
        why_set(out.why, sizeof out.why, "rename failed (errno=%d)", e);
        return out;
    }
    /* Rename committed: the new file is visible at path.  Never unlink or
     * rename back from here on. */
    s->tmp_path[0] = '\0';
    memcpy(s->tmp_path, s->path, strlen(s->path) + 1u);
    const char *dirp = dirname(s->tmp_path);
    int dfd = s->fs.open(s->fs.ud, dirp, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        int e = errno != 0 ? errno : EIO;
        out.res = FIRC_POLICY_IO_DURABILITY_UNKNOWN;
        out.err_no = e;
        why_set(out.why, sizeof out.why, "renamed, but dir open failed (durability unknown) (errno=%d)", e);
        return out;
    }
    do {
        rc = s->fs.fsync(s->fs.ud, dfd);
    } while (rc != 0 && errno == EINTR);
    int dir_err = rc != 0 ? (errno != 0 ? errno : EIO) : 0;
    (void)s->fs.close(s->fs.ud, dfd);
    if (rc != 0) {
        out.res = FIRC_POLICY_IO_DURABILITY_UNKNOWN;
        out.err_no = dir_err;
        why_set(out.why, sizeof out.why, "renamed, but dir fsync failed (durability unknown) (errno=%d)",
                dir_err);
        return out;
    }
    out.res = FIRC_POLICY_IO_OK;
    out.err_no = 0;
    out.why[0] = '\0';
    return out;
}

static void saver_observe_stack(pol_io_saver_t *s)
{
#if defined(__linux__)
    pthread_attr_t a;
    if (pthread_getattr_np(pthread_self(), &a) == 0) {
        size_t sz = 0;
        if (pthread_attr_getstacksize(&a, &sz) == 0) {
            pthread_mutex_lock(&s->mu);
            s->stack_bytes_observed = sz;
            pthread_mutex_unlock(&s->mu);
        }
        (void)pthread_attr_destroy(&a);
    }
#else
    (void)s;
#endif
}

static void realtime_deadline_ms(struct timespec *ts, uint64_t delta_ms)
{
    if (clock_gettime(CLOCK_REALTIME, ts) != 0) {
        ts->tv_sec = 0;
        ts->tv_nsec = 0;
        return;
    }
    uint64_t add_sec = delta_ms / 1000u;
    uint64_t add_ns = (delta_ms % 1000u) * 1000000u;
    uint64_t ns = (uint64_t)ts->tv_nsec + add_ns;
    ts->tv_sec += (time_t)(add_sec + ns / 1000000000u);
    ts->tv_nsec = (long)(ns % 1000000000u);
}

static void *saver_thread_main(void *arg)
{
    pol_io_saver_t *s = arg;
    saver_observe_stack(s);
    for (;;) {
        int is_final = 0;
        unsigned long attempt_seq;
        unsigned long attempt_force_seq;

        pthread_mutex_lock(&s->mu);
        for (;;) {
            if (s->stopping) {
                if (!s->final_requested || s->final_done) {
                    pthread_mutex_unlock(&s->mu);
                    goto done;
                }
                is_final = 1;
                break;
            }
            if (s->dirty_pending) {
                if (s->force_pending) {
                    break;
                }
                uint64_t now = mono_ms();
                uint64_t due = s->last_ok_ms + (uint64_t)s->save_interval_ms;
                if (s->retry_not_before_ms > due) {
                    due = s->retry_not_before_ms;
                }
                if (now >= due) {
                    break;
                }
                uint64_t delta = due - now;
                struct timespec ts;
                realtime_deadline_ms(&ts, delta);
                (void)pthread_cond_timedwait(&s->cv, &s->mu, &ts);
                continue;
            }
            (void)pthread_cond_wait(&s->cv, &s->mu);
        }
        attempt_seq = s->req_seq;
        attempt_force_seq = s->force_seq;
        s->dirty_pending = 0;
        s->force_pending = 0;
        s->in_flight = 1;
        pthread_mutex_unlock(&s->mu);

        uint64_t gen = 0;
        pol_io_snapshot_t *snap = s->snaps.acquire(s->snaps.ctx, &gen);
        struct saver_attempt_result ar;
        memset(&ar, 0, sizeof ar);
        if (snap == NULL) {
            ar.res = FIRC_POLICY_IO_FAILED;
            ar.err_no = ENOENT;
            why_set(ar.why, sizeof ar.why, "snapshot provider returned no snapshot");
        } else {
            pthread_mutex_lock(&s->mu);
            uint64_t barrier = s->clear_barrier;
            pthread_mutex_unlock(&s->mu);
            if (!(gen >= barrier)) {
                s->snaps.release(s->snaps.ctx, snap);
                ar.res = FIRC_POLICY_IO_FAILED;
                ar.discarded = 1;
                ar.err_no = ECANCELED;
                why_set(ar.why, sizeof ar.why, "stale snapshot below clear barrier");
            } else {
                ar = saver_write_snapshot(s, snap, gen);
                s->snaps.release(s->snaps.ctx, snap);
            }
        }

        pthread_mutex_lock(&s->mu);
        uint64_t now = mono_ms();
        if (ar.discarded) {
            if (is_final) {
                s->final_done = 1;
                s->final_result = FIRC_POLICY_IO_FAILED;
                s->final_errno = ar.err_no;
                why_set(s->final_why, sizeof s->final_why, "%s", ar.why);
            } else if (!s->stopping) {
                s->dirty_pending = 1;
                s->force_pending = 1;
            }
        } else {
            s->attempts_done++;
            s->have_result = 1;
            s->result_gen = gen;
            s->result_status = ar.res;
            s->result_errno = ar.err_no;
            why_set(s->result_why, sizeof s->result_why, "%s", ar.why);
            if (ar.res == FIRC_POLICY_IO_OK) {
                if (gen > s->durable_gen) {
                    s->durable_gen = gen;
                }
                s->last_ok_ms = now;
                s->retry_not_before_ms = 0;
            } else if (s->save_interval_ms > 0) {
                s->retry_not_before_ms = now + (uint64_t)s->save_interval_ms;
            } else {
                s->retry_not_before_ms = now + 1;
            }
            if (s->clear_barrier > 0 && gen >= s->clear_barrier && !s->barrier_done) {
                s->barrier_done = 1;
                s->barrier_result = ar.res;
                s->barrier_errno = ar.err_no;
                why_set(s->barrier_why, sizeof s->barrier_why, "%s", ar.why);
            }
            if (s->initial_pending && !s->initial_done) {
                s->initial_pending = 0;
                s->initial_done = 1;
                s->initial_result = ar.res;
                s->initial_gen = gen;
                s->initial_errno = ar.err_no;
                why_set(s->initial_why, sizeof s->initial_why, "%s", ar.why);
            }
            if (ar.res != FIRC_POLICY_IO_OK && !s->stopping) {
                s->dirty_pending = 1;
            }
            if (is_final) {
                s->final_done = 1;
                s->final_result = ar.res;
                s->final_errno = ar.err_no;
                why_set(s->final_why, sizeof s->final_why, "%s", ar.why);
            }
        }
        if (s->req_seq != attempt_seq) {
            s->dirty_pending = 1;
            if (s->force_seq != attempt_force_seq) {
                s->force_pending = 1;
            }
        }
        /* A barrier raised while this attempt was in flight must never be
         * stranded: if this non-discarded result predates the barrier (the
         * narrow rename race after the last abort check), retry the current
         * generation immediately.  Discarded attempts already set pending
         * above. */
        if (!ar.discarded && s->clear_barrier > 0 && gen < s->clear_barrier && !s->stopping) {
            s->dirty_pending = 1;
            s->force_pending = 1;
        }
        s->in_flight = 0;
        pthread_cond_broadcast(&s->cv);
        int discarded = ar.discarded;
        pthread_mutex_unlock(&s->mu);
        if (discarded) {
            /* Avoid a tight loop if the provider has not published the new
             * generation yet; wake on stop/request earlier via cond wait. */
            struct timespec ts;
            realtime_deadline_ms(&ts, 2);
            pthread_mutex_lock(&s->mu);
            if (!s->stopping) {
                (void)pthread_cond_timedwait(&s->cv, &s->mu, &ts);
            }
            pthread_mutex_unlock(&s->mu);
        }
    }
done:
    pthread_mutex_lock(&s->mu);
    s->thread_exited = 1;
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
    return NULL;
}

static void fill_status_fields(pol_io_saver_status_t *st, firc_policy_io_result_t res, uint64_t gen,
                               uint64_t durable_gen, int err_no, const char *why)
{
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof *st);
    st->result = res;
    st->gen = gen;
    st->durable_gen = durable_gen;
    st->err_no = err_no;
    snprintf(st->why, sizeof st->why, "%s", why != NULL ? why : "");
}

pol_io_saver_t *pol_io_saver_create(const pol_io_saver_config_t *cfg, char *why, size_t why_cap)
{
    why_clear(why, why_cap);
    if (cfg == NULL || cfg->path == NULL || cfg->path[0] == '\0' || strlen(cfg->path) >= POLICY_IO_PATH_MAX ||
        cfg->snaps.acquire == NULL || cfg->snaps.release == NULL || cfg->snaps.encode == NULL) {
        why_set(why, why_cap, "invalid saver configuration");
        return NULL;
    }
    pol_io_saver_t *s = calloc(1, sizeof *s);
    if (s == NULL) {
        why_set(why, why_cap, "out of memory");
        return NULL;
    }
    size_t plen = strlen(cfg->path);
    if (plen + 48u >= sizeof s->tmp_path) {
        free(s);
        why_set(why, why_cap, "policy path too long");
        return NULL;
    }
    if (pthread_mutex_init(&s->mu, NULL) != 0) {
        free(s);
        why_set(why, why_cap, "mutex init failed");
        return NULL;
    }
    if (pthread_cond_init(&s->cv, NULL) != 0) {
        (void)pthread_mutex_destroy(&s->mu);
        free(s);
        why_set(why, why_cap, "cond init failed");
        return NULL;
    }
    memcpy(s->path, cfg->path, plen + 1u);
    s->snaps = cfg->snaps;
    if (cfg->fs != NULL) {
        s->fs = *cfg->fs;
    } else {
        s->fs = saver_sys_fs;
    }
    if (s->fs.open == NULL) {
        s->fs.open = saver_sys_open;
    }
    if (s->fs.write == NULL) {
        s->fs.write = saver_sys_write;
    }
    if (s->fs.fsync == NULL) {
        s->fs.fsync = saver_sys_fsync;
    }
    if (s->fs.close == NULL) {
        s->fs.close = saver_sys_close;
    }
    if (s->fs.rename == NULL) {
        s->fs.rename = saver_sys_rename;
    }
    if (s->fs.unlink == NULL) {
        s->fs.unlink = saver_sys_unlink;
    }
    s->save_interval_ms = cfg->save_interval_ms != 0 ? cfg->save_interval_ms : POLICY_SAVE_INTERVAL_S * 1000u;
    s->snapshot_cap = cfg->snapshot_cap != 0 ? cfg->snapshot_cap : POLICY_SNAPSHOT_CAP;
    s->last_ok_ms = mono_ms();
    s->result_status = FIRC_POLICY_IO_OK;
    s->barrier_result = FIRC_POLICY_IO_FAILED;
    s->final_result = FIRC_POLICY_IO_OK;
    s->initial_result = FIRC_POLICY_IO_FAILED;
    return s;
}

static size_t saver_stack_attr_bytes(void)
{
    size_t sz = POLICY_SAVER_STACK_ATTR;
#if defined(_SC_THREAD_STACK_MIN)
    /* glibc on aarch64/mips/mipsel requires PTHREAD_STACK_MIN (128 KiB);
     * musl and x86_64 glibc allow the 60 KiB attr below. */
    long min = sysconf(_SC_THREAD_STACK_MIN);
    if (min > 0 && (size_t)min > sz) {
        sz = (size_t)min;
    }
#endif
    return sz;
}

int pol_io_saver_start(pol_io_saver_t *s, char *why, size_t why_cap)
{
    why_clear(why, why_cap);
    if (s == NULL) {
        why_set(why, why_cap, "null saver");
        return -1;
    }
    pthread_mutex_lock(&s->mu);
    if (s->started) {
        pthread_mutex_unlock(&s->mu);
        why_set(why, why_cap, "saver already started");
        return -1;
    }
    s->started = 1;
    s->stopping = 0;
    s->final_requested = 0;
    s->final_done = 0;
    s->dirty_pending = 1;
    s->force_pending = 1;
    s->initial_pending = 1;
    s->initial_done = 0;
    s->last_ok_ms = mono_ms();
    pthread_mutex_unlock(&s->mu);

    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        pthread_mutex_lock(&s->mu);
        s->started = 0;
        pthread_mutex_unlock(&s->mu);
        why_set(why, why_cap, "pthread_attr_init failed");
        return -1;
    }
    int src = pthread_attr_setstacksize(&attr, saver_stack_attr_bytes());
    if (src != 0) {
        (void)pthread_attr_destroy(&attr);
        pthread_mutex_lock(&s->mu);
        s->started = 0;
        pthread_mutex_unlock(&s->mu);
        why_set(why, why_cap, "pthread_attr_setstacksize failed (%d)", src);
        return -1;
    }
    int rc = pthread_create(&s->th, &attr, saver_thread_main, s);
    (void)pthread_attr_destroy(&attr);
    if (rc != 0) {
        pthread_mutex_lock(&s->mu);
        s->started = 0;
        pthread_mutex_unlock(&s->mu);
        why_set(why, why_cap, "pthread_create failed (%d)", rc);
        return -1;
    }
    return 0;
}

void pol_io_saver_request(pol_io_saver_t *s, int force)
{
    if (s == NULL) {
        return;
    }
    pthread_mutex_lock(&s->mu);
    s->req_seq++;
    if (force) {
        s->force_seq++;
        s->force_pending = 1;
    }
    s->dirty_pending = 1;
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
}

void pol_io_saver_clear_barrier(pol_io_saver_t *s, uint64_t clear_gen)
{
    if (s == NULL) {
        return;
    }
    pthread_mutex_lock(&s->mu);
    if (clear_gen > 0 && clear_gen >= s->clear_barrier) {
        s->clear_barrier = clear_gen;
        int durable_ok = s->durable_gen >= clear_gen && s->have_result &&
                         s->result_status == FIRC_POLICY_IO_OK && s->result_gen >= clear_gen;
        if (durable_ok) {
            /* The requested generation is already durably on disk (e.g. the
             * clear save triggered by pol_clear_begin finished before the
             * runtime raised the barrier).  Do not request a redundant save:
             * a post-barrier rename could race with readers of .policy. */
            s->barrier_done = 1;
            s->barrier_result = FIRC_POLICY_IO_OK;
            s->barrier_errno = 0;
            s->barrier_why[0] = '\0';
        } else {
            s->barrier_done = 0;
            s->barrier_result = FIRC_POLICY_IO_FAILED;
            s->barrier_errno = 0;
            s->barrier_why[0] = '\0';
            /* If an attempt is already in flight, let its completion satisfy
             * this barrier or schedule exactly one retry (discard/gen<barrier
             * paths above).  Bumping req/force seq here would always schedule
             * a second save after a successful in-flight attempt. */
            if (!s->in_flight) {
                s->req_seq++;
                s->force_seq++;
                s->dirty_pending = 1;
                s->force_pending = 1;
            }
        }
        pthread_cond_broadcast(&s->cv);
    }
    pthread_mutex_unlock(&s->mu);
}

void pol_io_saver_cancel(pol_io_saver_t *s)
{
    if (s == NULL) {
        return;
    }
    pthread_mutex_lock(&s->mu);
    s->cancel_seq++;
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
}

firc_policy_io_result_t pol_io_saver_wait_initial(pol_io_saver_t *s, pol_io_saver_status_t *st)
{
    if (s == NULL) {
        fill_status_fields(st, FIRC_POLICY_IO_INVAL, 0, 0, EINVAL, "null saver");
        return FIRC_POLICY_IO_INVAL;
    }
    pthread_mutex_lock(&s->mu);
    if (!s->started) {
        pthread_mutex_unlock(&s->mu);
        fill_status_fields(st, FIRC_POLICY_IO_INVAL, 0, 0, EINVAL, "saver not started");
        return FIRC_POLICY_IO_INVAL;
    }
    while (!s->initial_done) {
        if (s->stopping || s->thread_exited) {
            break;
        }
        (void)pthread_cond_wait(&s->cv, &s->mu);
    }
    firc_policy_io_result_t res;
    uint64_t gen = 0, durable = s->durable_gen;
    int err = 0;
    char why[160];
    why[0] = '\0';
    if (s->initial_done) {
        res = s->initial_result;
        gen = s->initial_gen;
        err = s->initial_errno;
        snprintf(why, sizeof why, "%s", s->initial_why);
    } else {
        res = FIRC_POLICY_IO_FAILED;
        err = ECANCELED;
        snprintf(why, sizeof why, "%s", "saver stopped before initial save");
    }
    durable = s->durable_gen;
    pthread_mutex_unlock(&s->mu);
    fill_status_fields(st, res, gen, durable, err, why);
    return res;
}

firc_policy_io_result_t pol_io_saver_wait_gen(pol_io_saver_t *s, uint64_t min_gen,
                                              pol_io_saver_status_t *st)
{
    if (s == NULL) {
        fill_status_fields(st, FIRC_POLICY_IO_INVAL, 0, 0, EINVAL, "null saver");
        return FIRC_POLICY_IO_INVAL;
    }
    if (min_gen == 0) {
        min_gen = 1;
    }
    pthread_mutex_lock(&s->mu);
    if (!s->started) {
        pthread_mutex_unlock(&s->mu);
        fill_status_fields(st, FIRC_POLICY_IO_INVAL, 0, 0, EINVAL, "saver not started");
        return FIRC_POLICY_IO_INVAL;
    }
    for (;;) {
        if (min_gen > 0 && s->durable_gen >= min_gen) {
            break;
        }
        if (min_gen > 0 && s->clear_barrier >= min_gen) {
            /* A barrier covers min_gen: only its own completion (or durable
             * success above) answers the wait; ignore an older result. */
            if (s->barrier_done) {
                break;
            }
        } else if (min_gen > 0 && s->have_result && s->result_gen >= min_gen &&
                   s->result_status != FIRC_POLICY_IO_OK) {
            break;
        }
        if (s->stopping && !s->final_requested) {
            break;
        }
        if (s->stopping && s->final_requested && s->final_done) {
            /* Final attempt completed; re-check durable/barrier fields, then stop. */
            if (min_gen > 0 && (s->durable_gen >= min_gen ||
                                (s->clear_barrier >= min_gen && s->barrier_done) ||
                                (!(s->clear_barrier >= min_gen) && s->have_result &&
                                 s->result_gen >= min_gen && s->result_status != FIRC_POLICY_IO_OK))) {
                continue;
            }
            break;
        }
        (void)pthread_cond_wait(&s->cv, &s->mu);
    }
    firc_policy_io_result_t res;
    uint64_t gen = 0;
    int err = 0;
    char why[160];
    why[0] = '\0';
    if (s->durable_gen >= min_gen) {
        res = FIRC_POLICY_IO_OK;
        gen = s->durable_gen;
    } else if (s->clear_barrier >= min_gen && s->barrier_done) {
        res = s->barrier_result;
        gen = s->result_gen;
        err = s->barrier_errno;
        snprintf(why, sizeof why, "%s", s->barrier_why);
    } else if (!(s->clear_barrier >= min_gen) && s->have_result && s->result_gen >= min_gen) {
        res = s->result_status;
        gen = s->result_gen;
        err = s->result_errno;
        snprintf(why, sizeof why, "%s", s->result_why);
    } else {
        res = FIRC_POLICY_IO_FAILED;
        gen = s->result_gen;
        err = ECANCELED;
        snprintf(why, sizeof why, "%s", "saver stopped before generation completed");
    }
    uint64_t durable = s->durable_gen;
    pthread_mutex_unlock(&s->mu);
    fill_status_fields(st, res, gen, durable, err, why);
    return res;
}

uint64_t pol_io_saver_attempts(pol_io_saver_t *s)
{
    if (s == NULL) {
        return 0;
    }
    pthread_mutex_lock(&s->mu);
    uint64_t v = s->attempts_done;
    pthread_mutex_unlock(&s->mu);
    return v;
}

firc_policy_io_result_t pol_io_saver_wait_attempt(pol_io_saver_t *s, uint64_t min_attempts,
                                                  pol_io_saver_status_t *st)
{
    if (s == NULL) {
        fill_status_fields(st, FIRC_POLICY_IO_INVAL, 0, 0, EINVAL, "null saver");
        return FIRC_POLICY_IO_INVAL;
    }
    pthread_mutex_lock(&s->mu);
    if (!s->started) {
        pthread_mutex_unlock(&s->mu);
        fill_status_fields(st, FIRC_POLICY_IO_INVAL, 0, 0, EINVAL, "saver not started");
        return FIRC_POLICY_IO_INVAL;
    }
    while (s->attempts_done < min_attempts) {
        if ((s->stopping && !s->final_requested) || s->thread_exited) {
            break;
        }
        (void)pthread_cond_wait(&s->cv, &s->mu);
    }
    firc_policy_io_result_t res;
    uint64_t gen = 0, durable = s->durable_gen;
    int err = 0;
    char why[160];
    why[0] = '\0';
    if (s->attempts_done >= min_attempts && s->have_result) {
        res = s->result_status;
        gen = s->result_gen;
        err = s->result_errno;
        snprintf(why, sizeof why, "%s", s->result_why);
    } else {
        res = FIRC_POLICY_IO_FAILED;
        err = ECANCELED;
        snprintf(why, sizeof why, "%s", "saver stopped before attempt completed");
    }
    pthread_mutex_unlock(&s->mu);
    fill_status_fields(st, res, gen, durable, err, why);
    return res;
}

void pol_io_saver_get_status(pol_io_saver_t *s, pol_io_saver_status_t *st)
{
    if (st == NULL) {
        return;
    }
    if (s == NULL) {
        fill_status_fields(st, FIRC_POLICY_IO_INVAL, 0, 0, EINVAL, "null saver");
        return;
    }
    pthread_mutex_lock(&s->mu);
    firc_policy_io_result_t res = s->have_result ? s->result_status : FIRC_POLICY_IO_OK;
    uint64_t gen = s->have_result ? s->result_gen : s->durable_gen;
    int err = s->have_result ? s->result_errno : 0;
    char why[160];
    snprintf(why, sizeof why, "%s", s->have_result ? s->result_why : "");
    uint64_t durable = s->durable_gen;
    pthread_mutex_unlock(&s->mu);
    fill_status_fields(st, res, gen, durable, err, why);
}

size_t pol_io_saver_stack_bytes(const pol_io_saver_t *s)
{
    if (s == NULL) {
        return 0;
    }
    pol_io_saver_t *m = (pol_io_saver_t *)s;
    pthread_mutex_lock(&m->mu);
    size_t v = m->stack_bytes_observed;
    pthread_mutex_unlock(&m->mu);
    return v;
}

size_t pol_io_saver_snapshot_cap(const pol_io_saver_t *s)
{
    return s != NULL ? s->snapshot_cap : 0;
}

size_t pol_io_saver_buffer_bytes(const pol_io_saver_t *s)
{
    return s != NULL ? (size_t)POLICY_IO_BUF : 0;
}

firc_policy_io_result_t pol_io_saver_stop(pol_io_saver_t *s, int final_save, char *why, size_t why_cap)
{
    why_clear(why, why_cap);
    if (s == NULL) {
        why_set(why, why_cap, "null saver");
        return FIRC_POLICY_IO_INVAL;
    }
    pthread_mutex_lock(&s->mu);
    if (!s->started) {
        pthread_mutex_unlock(&s->mu);
        return FIRC_POLICY_IO_OK;
    }
    if (!s->stopping) {
        s->stopping = 1;
        if (final_save) {
            s->final_requested = 1;
            s->final_done = 0;
            s->req_seq++;
            s->force_seq++;
            s->dirty_pending = 1;
            s->force_pending = 1;
        }
        pthread_cond_broadcast(&s->cv);
    }
    if (s->joined) {
        firc_policy_io_result_t res = s->final_requested ? s->final_result : FIRC_POLICY_IO_OK;
        int err = s->final_requested ? s->final_errno : 0;
        char fwhy[160];
        snprintf(fwhy, sizeof fwhy, "%s", s->final_requested ? s->final_why : "");
        pthread_mutex_unlock(&s->mu);
        if (res != FIRC_POLICY_IO_OK) {
            why_set(why, why_cap, "%s", fwhy[0] != '\0' ? fwhy : "final save failed");
        }
        (void)err;
        return res;
    }
    if (s->joining) {
        while (!s->joined) {
            (void)pthread_cond_wait(&s->cv, &s->mu);
        }
        firc_policy_io_result_t res = s->final_requested ? s->final_result : FIRC_POLICY_IO_OK;
        char fwhy[160];
        snprintf(fwhy, sizeof fwhy, "%s", s->final_requested ? s->final_why : "");
        pthread_mutex_unlock(&s->mu);
        if (res != FIRC_POLICY_IO_OK) {
            why_set(why, why_cap, "%s", fwhy[0] != '\0' ? fwhy : "final save failed");
        }
        return res;
    }
    s->joining = 1;
    pthread_t th = s->th;
    pthread_mutex_unlock(&s->mu);

    int jrc = pthread_join(th, NULL);

    pthread_mutex_lock(&s->mu);
    s->joined = 1;
    s->joining = 0;
    firc_policy_io_result_t res = s->final_requested ? s->final_result : FIRC_POLICY_IO_OK;
    char fwhy[160];
    snprintf(fwhy, sizeof fwhy, "%s", s->final_requested ? s->final_why : "");
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
    if (jrc != 0) {
        why_set(why, why_cap, "pthread_join failed (%d)", jrc);
        return FIRC_POLICY_IO_FAILED;
    }
    if (res != FIRC_POLICY_IO_OK) {
        why_set(why, why_cap, "%s", fwhy[0] != '\0' ? fwhy : "final save failed");
    }
    return res;
}

void pol_io_saver_destroy(pol_io_saver_t *s)
{
    if (s == NULL) {
        return;
    }
    if (s->started) {
        (void)pol_io_saver_stop(s, 0, NULL, 0);
    }
    (void)pthread_cond_destroy(&s->cv);
    (void)pthread_mutex_destroy(&s->mu);
    free(s);
}
