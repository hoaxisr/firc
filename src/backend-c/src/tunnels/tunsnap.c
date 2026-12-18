#include "firc/tunsnap.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#if defined(SYS_memfd_create)
/* glibc/musl do not declare syscall() under the project's POSIX.1-2008 mode. */
extern long syscall(long number, ...);
#endif
#endif

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001u
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002u
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004u
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE 0x0008u
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001u
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002u
#endif

#define TUNSNAP_ALL_SEALS \
    (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL)
#define TUNSNAP_TEMP_PATH_MAX 512u

struct firc_tunsnap_handle {
    uint8_t *bytes;
    size_t len;
    uint8_t digest[FIRC_SHA256_DIGEST_LEN];
    uint64_t generation;
    size_t refcount;
    bool active;
};

struct firc_tunsnap_cache {
    firc_tunsnap_handle_t slots[FIRC_TUNSNAP_CACHE_MAX_GENERATIONS];
    size_t live_generations;
    size_t live_bytes;
    size_t live_refs;
    uint64_t next_generation;
    uint64_t acquires;
    uint64_t retains;
    uint64_t dedupes;
    uint64_t releases;
    uint64_t generations_freed;
    uint64_t rejected_releases;
    uint64_t limit_refusals;
};

static void snap_err(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                     const char *field, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static void snap_err(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                     const char *field, const char *fmt, ...) {
    if (err == NULL) { return; }
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(why, sizeof why, fmt, ap);
    va_end(ap);
    firc_strategy_error_set(err, kind, field, why);
}

static bool handle_in_cache(const firc_tunsnap_cache_t *cache, const firc_tunsnap_handle_t *handle) {
    return cache != NULL && handle != NULL &&
           (handle == &cache->slots[0] || handle == &cache->slots[1]);
}

static int next_generation(firc_tunsnap_cache_t *cache, uint64_t *out) {
    if (cache->next_generation == UINT64_MAX) { return -1; }
    cache->next_generation++;
    *out = cache->next_generation;
    return 0;
}

firc_tunsnap_cache_t *firc_tunsnap_cache_new(void) {
    firc_tunsnap_cache_t *cache = calloc(1, sizeof *cache);
    if (cache == NULL) { return NULL; }
    for (size_t i = 0; i < FIRC_TUNSNAP_CACHE_MAX_GENERATIONS; i++) {
        cache->slots[i].generation = 0;
    }
    return cache;
}

void firc_tunsnap_cache_free(firc_tunsnap_cache_t *cache) {
    if (cache == NULL) { return; }
    for (size_t i = 0; i < FIRC_TUNSNAP_CACHE_MAX_GENERATIONS; i++) {
        free(cache->slots[i].bytes);
        cache->slots[i].bytes = NULL;
    }
    free(cache);
}

firc_err_t firc_tunsnap_cache_acquire(firc_tunsnap_cache_t *cache, const uint8_t *bytes, size_t len,
                                      firc_tunsnap_handle_t **out, firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (out != NULL) { *out = NULL; }
    if (cache == NULL || bytes == NULL || out == NULL) {
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle", "invalid snapshot handle argument");
        return FIRC_ERR_INVAL;
    }
    if (len == 0 || len > FIRC_TUNSNAP_MAX_BYTES) {
        cache->limit_refusals++;
        snap_err(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "snapshot-handle",
                 "snapshot serialized length %zu is outside 1..%zu", len, FIRC_TUNSNAP_MAX_BYTES);
        return FIRC_ERR_LIMIT;
    }
    uint8_t digest[FIRC_SHA256_DIGEST_LEN];
    firc_sha256(bytes, len, digest);
    for (size_t i = 0; i < FIRC_TUNSNAP_CACHE_MAX_GENERATIONS; i++) {
        firc_tunsnap_handle_t *h = &cache->slots[i];
        if (!h->active || h->len != len || memcmp(h->digest, digest, sizeof digest) != 0) { continue; }
        if (memcmp(h->bytes, bytes, len) != 0) { continue; }
        h->refcount++;
        cache->live_refs++;
        cache->dedupes++;
        *out = h;
        return FIRC_OK;
    }
    if (cache->live_generations >= FIRC_TUNSNAP_CACHE_MAX_GENERATIONS) {
        cache->limit_refusals++;
        snap_err(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "snapshot-cache",
                 "snapshot cache already holds %zu generations (max %u, serialized %zu/%zu bytes)",
                 cache->live_generations, FIRC_TUNSNAP_CACHE_MAX_GENERATIONS, cache->live_bytes,
                 FIRC_TUNSNAP_CACHE_MAX_BYTES);
        return FIRC_ERR_LIMIT;
    }
    if (len > FIRC_TUNSNAP_CACHE_MAX_BYTES || cache->live_bytes > FIRC_TUNSNAP_CACHE_MAX_BYTES - len) {
        cache->limit_refusals++;
        snap_err(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "snapshot-cache",
                 "serialized snapshot cache would exceed %zu bytes (%zu + %zu)",
                 FIRC_TUNSNAP_CACHE_MAX_BYTES, cache->live_bytes, len);
        return FIRC_ERR_LIMIT;
    }
    uint64_t gen = 0;
    if (next_generation(cache, &gen) != 0) {
        cache->limit_refusals++;
        snap_err(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "snapshot-cache",
                 "snapshot handle generation counter exhausted");
        return FIRC_ERR_LIMIT;
    }
    firc_tunsnap_handle_t *slot = NULL;
    for (size_t i = 0; i < FIRC_TUNSNAP_CACHE_MAX_GENERATIONS; i++) {
        if (!cache->slots[i].active) {
            slot = &cache->slots[i];
            break;
        }
    }
    if (slot == NULL) {
        cache->limit_refusals++;
        snap_err(err, FIRC_STRATEGY_ERROR_SET_LIMIT, "snapshot-cache", "snapshot cache has no free slot");
        return FIRC_ERR_LIMIT;
    }
    uint8_t *copy = malloc(len);
    if (copy == NULL) {
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle", "out of memory copying snapshot bytes");
        return FIRC_ERR_NOMEM;
    }
    memcpy(copy, bytes, len);
    slot->bytes = copy;
    slot->len = len;
    memcpy(slot->digest, digest, sizeof digest);
    slot->generation = gen;
    slot->refcount = 1;
    slot->active = true;
    cache->live_generations++;
    cache->live_bytes += len;
    cache->live_refs++;
    cache->acquires++;
    *out = slot;
    return FIRC_OK;
}

firc_err_t firc_tunsnap_cache_retain(firc_tunsnap_cache_t *cache,
                                     const firc_tunsnap_handle_t *handle,
                                     uint64_t expected_generation, firc_tunsnap_handle_t **out,
                                     firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (out != NULL) { *out = NULL; }
    if (cache == NULL || handle == NULL || out == NULL) {
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle", "invalid snapshot retain argument");
        return FIRC_ERR_INVAL;
    }
    if (!handle_in_cache(cache, handle)) {
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle", "snapshot handle is foreign to this cache");
        return FIRC_ERR_INVAL;
    }
    if (!handle->active) {
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle", "snapshot handle is not active");
        return FIRC_ERR_STATE;
    }
    if (expected_generation == 0 || handle->generation != expected_generation) {
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle",
                 "snapshot handle generation mismatch (expected %llu, current %llu)",
                 (unsigned long long)expected_generation, (unsigned long long)handle->generation);
        return FIRC_ERR_STATE;
    }
    firc_tunsnap_handle_t *mutable = (firc_tunsnap_handle_t *)handle;
    mutable->refcount++;
    cache->live_refs++;
    cache->retains++;
    *out = mutable;
    return FIRC_OK;
}

firc_err_t firc_tunsnap_cache_release(firc_tunsnap_cache_t *cache,
                                      const firc_tunsnap_handle_t *handle,
                                      uint64_t expected_generation, firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (cache == NULL || handle == NULL) {
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle", "invalid snapshot release argument");
        return FIRC_ERR_INVAL;
    }
    if (!handle_in_cache(cache, handle)) {
        cache->rejected_releases++;
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle", "snapshot handle is foreign to this cache");
        return FIRC_ERR_INVAL;
    }
    if (!handle->active) {
        cache->rejected_releases++;
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle",
                 "snapshot handle release rejected: already inactive/double release");
        return FIRC_ERR_NOENT;
    }
    if (expected_generation == 0 || handle->generation != expected_generation) {
        cache->rejected_releases++;
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle",
                 "snapshot handle release rejected: generation mismatch (expected %llu, current %llu)",
                 (unsigned long long)expected_generation, (unsigned long long)handle->generation);
        return FIRC_ERR_STATE;
    }
    if (handle->refcount == 0 || cache->live_refs == 0) {
        cache->rejected_releases++;
        snap_err(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-handle",
                 "snapshot handle release rejected: refcount underflow");
        return FIRC_ERR_STATE;
    }
    firc_tunsnap_handle_t *mutable = (firc_tunsnap_handle_t *)handle;
    mutable->refcount--;
    cache->live_refs--;
    cache->releases++;
    if (mutable->refcount == 0) {
        free(mutable->bytes);
        mutable->bytes = NULL;
        cache->live_bytes -= mutable->len;
        mutable->len = 0;
        mutable->active = false;
        if (cache->live_generations > 0) { cache->live_generations--; }
        cache->generations_freed++;
    }
    return FIRC_OK;
}

bool firc_tunsnap_handle_is_active(const firc_tunsnap_handle_t *handle) {
    return handle != NULL && handle->active && handle->bytes != NULL;
}

size_t firc_tunsnap_handle_len(const firc_tunsnap_handle_t *handle) {
    return firc_tunsnap_handle_is_active(handle) ? handle->len : 0u;
}

const uint8_t *firc_tunsnap_handle_bytes(const firc_tunsnap_handle_t *handle, size_t *out_len) {
    if (!firc_tunsnap_handle_is_active(handle)) {
        if (out_len != NULL) { *out_len = 0; }
        return NULL;
    }
    if (out_len != NULL) { *out_len = handle->len; }
    return handle->bytes;
}

void firc_tunsnap_handle_digest(const firc_tunsnap_handle_t *handle,
                                uint8_t out[FIRC_SHA256_DIGEST_LEN]) {
    if (out == NULL) { return; }
    if (!firc_tunsnap_handle_is_active(handle)) {
        memset(out, 0, FIRC_SHA256_DIGEST_LEN);
        return;
    }
    memcpy(out, handle->digest, FIRC_SHA256_DIGEST_LEN);
}

uint64_t firc_tunsnap_handle_generation(const firc_tunsnap_handle_t *handle) {
    return handle != NULL ? handle->generation : 0u;
}

size_t firc_tunsnap_handle_refcount(const firc_tunsnap_handle_t *handle) {
    return firc_tunsnap_handle_is_active(handle) ? handle->refcount : 0u;
}

size_t firc_tunsnap_cache_count(const firc_tunsnap_cache_t *cache) {
    return cache != NULL ? cache->live_generations : 0u;
}

const firc_tunsnap_handle_t *firc_tunsnap_cache_at(const firc_tunsnap_cache_t *cache, size_t index) {
    if (cache == NULL) { return NULL; }
    size_t seen = 0;
    for (size_t i = 0; i < FIRC_TUNSNAP_CACHE_MAX_GENERATIONS; i++) {
        if (!cache->slots[i].active) { continue; }
        if (seen == index) { return &cache->slots[i]; }
        seen++;
    }
    return NULL;
}

bool firc_tunsnap_cache_is_clean(const firc_tunsnap_cache_t *cache) {
    return cache == NULL || (cache->live_generations == 0 && cache->live_bytes == 0 &&
                             cache->live_refs == 0);
}

void firc_tunsnap_cache_stats(const firc_tunsnap_cache_t *cache, firc_tunsnap_cache_stats_t *out) {
    if (out == NULL) { return; }
    memset(out, 0, sizeof *out);
    if (cache == NULL) { return; }
    out->live_generations = cache->live_generations;
    out->max_generations = FIRC_TUNSNAP_CACHE_MAX_GENERATIONS;
    out->live_bytes = cache->live_bytes;
    out->max_bytes = FIRC_TUNSNAP_CACHE_MAX_BYTES;
    out->live_refs = cache->live_refs;
    out->next_generation = cache->next_generation;
    out->acquires = cache->acquires;
    out->retains = cache->retains;
    out->dedupes = cache->dedupes;
    out->releases = cache->releases;
    out->generations_freed = cache->generations_freed;
    out->rejected_releases = cache->rejected_releases;
    out->limit_refusals = cache->limit_refusals;
}

/* ---- read-only FD export ------------------------------------------------ */

static int sys_memfd_create(const char *name, unsigned int flags, void *ud) {
    (void)ud;
#if defined(__linux__) && defined(SYS_memfd_create)
    long r = syscall(SYS_memfd_create, name, flags);
    if (r < 0) { return -1; }
    return (int)r;
#else
    (void)name;
    (void)flags;
    errno = ENOSYS;
    return -1;
#endif
}

static int sys_create_temp(const char *dir, char *path, size_t cap, void *ud) {
    (void)ud;
    int n = snprintf(path, cap, "%s/firc-d2-snap-XXXXXX", dir);
    if (n < 0 || (size_t)n >= cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return mkstemp(path);
}

static ssize_t sys_write_fn(int fd, const void *buf, size_t len, void *ud) {
    (void)ud;
    return write(fd, buf, len);
}

static int sys_fchmod_fn(int fd, mode_t mode, void *ud) {
    (void)ud;
    return fchmod(fd, mode);
}

static int sys_seal_fn(int fd, unsigned int seals, void *ud) {
    (void)ud;
#if defined(__linux__)
    return fcntl(fd, F_ADD_SEALS, (int)seals);
#else
    (void)fd;
    (void)seals;
    errno = ENOSYS;
    return -1;
#endif
}

static int sys_open_readonly(const char *path, void *ud) {
    (void)ud;
    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    return open(path, flags);
}

static int sys_unlink_fn(const char *path, void *ud) {
    (void)ud;
    return unlink(path);
}

static int sys_lseek_fn(int fd, off_t off, int whence, void *ud) {
    (void)ud;
    return (int)lseek(fd, off, whence);
}

static int sys_close_fn(int fd, void *ud) {
    (void)ud;
    return close(fd);
}

static void snap_export_err(firc_strategy_error_t *err, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void snap_export_err(firc_strategy_error_t *err, const char *fmt, ...) {
    if (err == NULL) { return; }
    char why[FIRC_STRATEGY_ERR_WHY_MAX];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(why, sizeof why, fmt, ap);
    va_end(ap);
    firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-fd", why);
}

typedef struct export_ops_resolved {
    const firc_tunsnap_fd_ops_t *o;
} export_ops_resolved_t;

static int op_memfd(export_ops_resolved_t r, const char *name, unsigned int flags) {
    if (r.o != NULL && r.o->memfd_create != NULL) { return r.o->memfd_create(name, flags, r.o->ud); }
    return sys_memfd_create(name, flags, r.o != NULL ? r.o->ud : NULL);
}

static int op_create_temp(export_ops_resolved_t r, const char *dir, char *path, size_t cap) {
    if (r.o != NULL && r.o->create_temp != NULL) {
        path[0] = '\0';
        return r.o->create_temp(dir, path, cap, r.o->ud);
    }
    return sys_create_temp(dir, path, cap, r.o != NULL ? r.o->ud : NULL);
}

static ssize_t op_write(export_ops_resolved_t r, int fd, const void *buf, size_t len) {
    if (r.o != NULL && r.o->write != NULL) { return r.o->write(fd, buf, len, r.o->ud); }
    return sys_write_fn(fd, buf, len, r.o != NULL ? r.o->ud : NULL);
}

static int op_fchmod(export_ops_resolved_t r, int fd, mode_t mode) {
    if (r.o != NULL && r.o->fchmod != NULL) { return r.o->fchmod(fd, mode, r.o->ud); }
    return sys_fchmod_fn(fd, mode, r.o != NULL ? r.o->ud : NULL);
}

static int op_seal(export_ops_resolved_t r, int fd, unsigned int seals) {
    if (r.o != NULL && r.o->seal != NULL) { return r.o->seal(fd, seals, r.o->ud); }
    return sys_seal_fn(fd, seals, r.o != NULL ? r.o->ud : NULL);
}

static int op_open_readonly(export_ops_resolved_t r, const char *path) {
    if (r.o != NULL && r.o->open_readonly != NULL) { return r.o->open_readonly(path, r.o->ud); }
    return sys_open_readonly(path, r.o != NULL ? r.o->ud : NULL);
}

static int op_unlink(export_ops_resolved_t r, const char *path) {
    if (r.o != NULL && r.o->unlink != NULL) { return r.o->unlink(path, r.o->ud); }
    return sys_unlink_fn(path, r.o != NULL ? r.o->ud : NULL);
}

static int op_lseek(export_ops_resolved_t r, int fd, off_t off, int whence) {
    if (r.o != NULL && r.o->lseek != NULL) { return r.o->lseek(fd, off, whence, r.o->ud); }
    return sys_lseek_fn(fd, off, whence, r.o != NULL ? r.o->ud : NULL);
}

static int op_close(export_ops_resolved_t r, int fd) {
    if (fd < 0) { return 0; }
    if (r.o != NULL && r.o->close != NULL) { return r.o->close(fd, r.o->ud); }
    return sys_close_fn(fd, r.o != NULL ? r.o->ud : NULL);
}

static void op_close_quiet(export_ops_resolved_t r, int *fd) {
    if (fd != NULL && *fd >= 0) {
        (void)op_close(r, *fd);
        *fd = -1;
    }
}

static bool set_cloexec(int fd) {
    return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}

static int write_all(export_ops_resolved_t r, int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = op_write(r, fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        if ((size_t)n > len - off) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

firc_err_t firc_tunsnap_export_fd(const firc_tunsnap_handle_t *handle, const char *fallback_dir,
                                  const firc_tunsnap_fd_ops_t *ops,
                                  firc_tunsnap_fd_result_t *out, firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (out != NULL) {
        memset(out, 0, sizeof *out);
        out->fd = -1;
    }
    if (handle == NULL || out == NULL || !firc_tunsnap_handle_is_active(handle) ||
        handle->bytes == NULL || handle->len == 0) {
        snap_export_err(err, "invalid or inactive snapshot handle for FD export");
        return FIRC_ERR_INVAL;
    }
    export_ops_resolved_t r = {ops};
    const uint8_t *data = handle->bytes;
    size_t len = handle->len;
    const char *name = "firc-d2-snapshot";
    int memfd_errno = 0;

    int fd = op_memfd(r, name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd >= 0) {
        if (!set_cloexec(fd)) {
            int e = errno;
            op_close_quiet(r, &fd);
            snap_export_err(err, "memfd snapshot FD_CLOEXEC failed: errno %d", e);
            return FIRC_ERR_IO;
        }
        if (write_all(r, fd, data, len) != 0) {
            int e = errno;
            op_close_quiet(r, &fd);
            snap_export_err(err, "memfd snapshot write failed: errno %d", e);
            return FIRC_ERR_IO;
        }
        if (op_seal(r, fd, (unsigned int)TUNSNAP_ALL_SEALS) != 0) {
            int e = errno;
            op_close_quiet(r, &fd);
            snap_export_err(err, "memfd snapshot sealing failed: errno %d", e);
            return FIRC_ERR_IO;
        }
        if (op_lseek(r, fd, 0, SEEK_SET) != 0) {
            int e = errno;
            op_close_quiet(r, &fd);
            snap_export_err(err, "memfd snapshot lseek failed: errno %d", e);
            return FIRC_ERR_IO;
        }
        out->fd = fd;
        out->memfd = true;
        out->fallback_used = false;
        out->memfd_errno = 0;
        out->bytes = len;
        out->handle_generation = handle->generation;
        memcpy(out->digest, handle->digest, sizeof out->digest);
        return FIRC_OK;
    }
    memfd_errno = errno;

    const char *dir = fallback_dir;
    if (dir == NULL || dir[0] == '\0') { dir = "/tmp"; }
    char path[TUNSNAP_TEMP_PATH_MAX];
    path[0] = '\0';
    int wfd = op_create_temp(r, dir, path, sizeof path);
    if (wfd < 0) {
        int e = errno;
        snap_export_err(err, "snapshot temp fallback create failed: errno %d (memfd errno %d)", e,
                        memfd_errno);
        return FIRC_ERR_IO;
    }
    bool linked = true;
    int rofd = -1;
    int fail_errno = 0;
    const char *stage = NULL;
    if (!set_cloexec(wfd)) {
        fail_errno = errno;
        stage = "FD_CLOEXEC";
        goto fail;
    }
    if (op_fchmod(r, wfd, (mode_t)0600) != 0) {
        fail_errno = errno;
        stage = "chmod 0600";
        goto fail;
    }
    if (write_all(r, wfd, data, len) != 0) {
        fail_errno = errno;
        stage = "write";
        goto fail;
    }
    if (op_fchmod(r, wfd, (mode_t)0400) != 0) {
        fail_errno = errno;
        stage = "chmod 0400";
        goto fail;
    }
    if (op_lseek(r, wfd, 0, SEEK_SET) != 0) {
        fail_errno = errno;
        stage = "lseek writer";
        goto fail;
    }
    rofd = op_open_readonly(r, path);
    if (rofd < 0) {
        fail_errno = errno;
        stage = "open read-only";
        goto fail;
    }
    if (!set_cloexec(rofd)) {
        fail_errno = errno;
        stage = "read-only FD_CLOEXEC";
        goto fail;
    }
    struct stat wst;
    struct stat rst;
    if (fstat(wfd, &wst) != 0 || fstat(rofd, &rst) != 0) {
        fail_errno = errno;
        stage = "fstat";
        goto fail;
    }
    if (wst.st_dev != rst.st_dev || wst.st_ino != rst.st_ino || rst.st_size < 0 ||
        (uintmax_t)rst.st_size != (uintmax_t)len) {
        fail_errno = EIO;
        stage = "temp identity/size verification";
        goto fail;
    }
    if (op_unlink(r, path) != 0) {
        fail_errno = errno;
        stage = "unlink";
        goto fail;
    }
    linked = false;
    if (op_close(r, wfd) != 0) {
        fail_errno = errno;
        wfd = -1;
        stage = "close writer";
        goto fail;
    }
    wfd = -1;
    if (op_lseek(r, rofd, 0, SEEK_SET) != 0) {
        fail_errno = errno;
        stage = "lseek read-only";
        goto fail;
    }
    out->fd = rofd;
    out->memfd = false;
    out->fallback_used = true;
    out->memfd_errno = memfd_errno;
    out->bytes = len;
    out->handle_generation = handle->generation;
    memcpy(out->digest, handle->digest, sizeof out->digest);
    return FIRC_OK;

fail:
    op_close_quiet(r, &rofd);
    op_close_quiet(r, &wfd);
    if (linked && path[0] != '\0') { (void)op_unlink(r, path); }
    snap_export_err(err, "snapshot temp fallback %s failed: errno %d (memfd errno %d)",
                    stage != NULL ? stage : "setup", fail_errno, memfd_errno);
    return FIRC_ERR_IO;
}

firc_err_t firc_tunsnap_export_fd_sys(const firc_tunsnap_handle_t *handle, const char *fallback_dir,
                                      firc_tunsnap_fd_result_t *out, firc_strategy_error_t *err) {
    return firc_tunsnap_export_fd(handle, fallback_dir, NULL, out, err);
}

void firc_tunsnap_fd_close(int fd) {
    if (fd >= 0) { (void)close(fd); }
}
