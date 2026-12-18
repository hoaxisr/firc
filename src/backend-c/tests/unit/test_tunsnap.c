#include "greatest.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/syscall.h>
#if defined(SYS_memfd_create)
extern long syscall(long number, ...);
#endif
#endif
#include <unistd.h>

#include "tmpdirs.h"

#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/tunsnap.h"

#ifndef FIRC_TUNSNAP_TEST_MINIMAL
#include "strategy_test_util.h"

#include "firc/strategy_compat.h"
#include "firc/strategy_snapshot.h"
#include "firc/strategy_snapshot_host.h"
#endif

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001u
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002u
#endif

/* Runtime probe matching the production sys_memfd_create/sealing path:
 * qemu-user targets or old sysroot headers may lack memfd/seals, in which
 * case the exported FD must use the unlinked read-only fallback. */
static bool runtime_sealed_memfd_expected(void) {
#if defined(__linux__) && defined(SYS_memfd_create)
    long fd = syscall(SYS_memfd_create, "firc-tunsnap-test-probe",
                      (unsigned int)(MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (fd < 0) { return false; }
    int rc = fcntl((int)fd, F_ADD_SEALS, (int)0x0f);
    (void)close((int)fd);
    return rc == 0;
#else
    return false;
#endif
}

static void fill_pattern(uint8_t *buf, size_t len, unsigned seed) {
    uint32_t x = seed * 2654435761u + 17u;
    for (size_t i = 0; i < len; i++) {
        x = x * 1664525u + 1013904223u;
        buf[i] = (uint8_t)(x >> 24);
    }
}

static bool read_exact_fd(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) { continue; }
            return false;
        }
        if (n == 0) { return false; }
        off += (size_t)n;
    }
    return true;
}

static bool dir_is_empty(const char *path) {
    DIR *d = opendir(path);
    if (d == NULL) { return false; }
    bool empty = true;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0) {
            empty = false;
            break;
        }
    }
    closedir(d);
    return empty;
}

static bool fd_is_closed(int fd) {
    errno = 0;
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static bool write_refused(int fd) {
    errno = 0;
    ssize_t n = write(fd, "x", 1);
    return n == -1;
}

TEST cache_content_key_dedupe_refcount_and_generation_safety(void) {
    firc_tunsnap_cache_t *cache = firc_tunsnap_cache_new();
    ASSERT(cache != NULL);
    static const uint8_t abc[3] = {'a', 'b', 'c'};
    static const uint8_t expected_sha[FIRC_SHA256_DIGEST_LEN] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint8_t input[3] = {'a', 'b', 'c'};
    firc_strategy_error_t err;
    firc_tunsnap_handle_t *h1 = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, input, sizeof input, &h1, &err));
    ASSERT(h1 != NULL);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h1));
    ASSERT_EQ(FIRC_STRATEGY_ERROR_NONE, err.kind);
    ASSERT_EQ(sizeof input, firc_tunsnap_handle_len(h1));
    size_t blen = 0;
    const uint8_t *b = firc_tunsnap_handle_bytes(h1, &blen);
    ASSERT(b != NULL && blen == sizeof input);
    ASSERT_EQ(0, memcmp(b, abc, sizeof abc));
    uint8_t dg[FIRC_SHA256_DIGEST_LEN];
    firc_tunsnap_handle_digest(h1, dg);
    ASSERT_EQ(0, memcmp(dg, expected_sha, sizeof expected_sha));
    uint64_t gen1 = firc_tunsnap_handle_generation(h1);
    ASSERT(gen1 > 0);

    /* Caller buffer mutation does not affect the immutable handle bytes. */
    input[0] = 'z';
    b = firc_tunsnap_handle_bytes(h1, &blen);
    ASSERT(b != NULL && b[0] == 'a');

    firc_tunsnap_handle_t *h2 = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, abc, sizeof abc, &h2, &err));
    ASSERT(h2 == h1);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h1));
    firc_tunsnap_cache_stats_t st;
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(1u, st.live_generations);
    ASSERT_EQ(2u, st.max_generations);
    ASSERT_EQ(3u, st.live_bytes);
    ASSERT_EQ((size_t)4u * 1024u * 1024u, st.max_bytes);
    ASSERT_EQ(2u, st.live_refs);
    ASSERT_EQ(1u, st.acquires);
    ASSERT_EQ(1u, st.dedupes);

    static const uint8_t abd[3] = {'a', 'b', 'd'};
    firc_tunsnap_handle_t *h3 = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, abd, sizeof abd, &h3, &err));
    ASSERT(h3 != NULL && h3 != h1);
    uint64_t gen2 = firc_tunsnap_handle_generation(h3);
    ASSERT(gen2 > gen1);
    ASSERT_EQ(2u, firc_tunsnap_cache_count(cache));
    ASSERT(firc_tunsnap_cache_at(cache, 0) != NULL);
    ASSERT(firc_tunsnap_cache_at(cache, 1) != NULL);
    ASSERT(firc_tunsnap_cache_at(cache, 2) == NULL);

    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h1, gen1, &err));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h1));
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(2u, st.live_generations);
    ASSERT_EQ(6u, st.live_bytes);
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h1, gen1, &err));
    ASSERT(!firc_tunsnap_handle_is_active(h1));
    ASSERT_EQ(0u, firc_tunsnap_handle_len(h1));
    ASSERT(firc_tunsnap_handle_bytes(h1, &blen) == NULL && blen == 0);
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(1u, st.live_generations);
    ASSERT_EQ(3u, st.live_bytes);
    ASSERT_EQ(1u, st.generations_freed);

    /* Double release and stale/foreign release are rejected without underflow. */
    ASSERT_EQ(FIRC_ERR_NOENT, firc_tunsnap_cache_release(cache, h1, gen1, &err));
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsnap_cache_release(cache, h3, gen1, &err));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h3));
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(1u, st.live_generations);
    ASSERT_EQ(3u, st.live_bytes);
    ASSERT_EQ(1u, st.live_refs);
    ASSERT_EQ(2u, st.rejected_releases);

    firc_tunsnap_cache_t *other = firc_tunsnap_cache_new();
    ASSERT(other != NULL);
    firc_tunsnap_handle_t *foreign = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(other, abc, sizeof abc, &foreign, &err));
    ASSERT(foreign != NULL);
    uint64_t fgen = firc_tunsnap_handle_generation(foreign);
    ASSERT(firc_tunsnap_cache_release(cache, foreign, fgen, &err) != FIRC_OK);
    ASSERT_EQ(1u, firc_tunsnap_cache_count(cache));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(foreign));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsnap_cache_retain(cache, foreign, fgen, &h2, &err));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_retain(cache, h3, gen2, &h2, &err));
    ASSERT(h2 == h3 && firc_tunsnap_handle_refcount(h3) == 2u);
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h3, gen2, &err));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h3, gen2, &err));
    ASSERT(firc_tunsnap_cache_is_clean(cache));

    /* Slot reuse gets a fresh monotonic generation; old generation is stale. */
    firc_tunsnap_handle_t *hnew = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, abd, sizeof abd, &hnew, &err));
    ASSERT(hnew != NULL);
    uint64_t gen3 = firc_tunsnap_handle_generation(hnew);
    ASSERT(gen3 > gen2);
    ASSERT_EQ(FIRC_ERR_STATE, firc_tunsnap_cache_release(cache, hnew, gen2, &err));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(hnew));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, hnew, gen3, &err));
    ASSERT(firc_tunsnap_cache_is_clean(cache));

    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(other, foreign, fgen, &err));
    ASSERT(firc_tunsnap_cache_is_clean(other));
    firc_tunsnap_cache_free(other);
    firc_tunsnap_cache_free(cache);
    PASS();
}

static enum greatest_test_res check_cache_limits(firc_tunsnap_cache_t *cache, const uint8_t *a,
                                                 const uint8_t *b, const uint8_t *over,
                                                 size_t two_mib) {
    firc_strategy_error_t err;
    firc_tunsnap_handle_t *h1 = NULL;
    firc_tunsnap_handle_t *h2 = NULL;
    firc_tunsnap_handle_t *h3 = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, a, two_mib, &h1, &err));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, b, two_mib, &h2, &err));
    ASSERT(h1 != NULL && h2 != NULL && h1 != h2);
    firc_tunsnap_cache_stats_t st;
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(2u, st.live_generations);
    ASSERT_EQ((size_t)4u * 1024u * 1024u, st.live_bytes);
    ASSERT_EQ(st.max_bytes, st.live_bytes);

    /* Exact 4 MiB / 2 generations accepted; any third generation refused. */
    static const uint8_t tiny[1] = {0x42};
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_tunsnap_cache_acquire(cache, tiny, sizeof tiny, &h3, &err));
    ASSERT(h3 == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(2u, st.live_generations);
    ASSERT_EQ((size_t)4u * 1024u * 1024u, st.live_bytes);
    ASSERT_EQ(1u, st.limit_refusals);

    /* Per-handle serialized maximum is 2 MiB: 2 MiB+1 refused before state change. */
    uint64_t g2 = firc_tunsnap_handle_generation(h2);
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h2, g2, &err));
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_tunsnap_cache_acquire(cache, over, two_mib + 1u, &h3, &err));
    ASSERT(h3 == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(1u, st.live_generations);
    ASSERT_EQ(two_mib, st.live_bytes);
    ASSERT_EQ(2u, st.limit_refusals);

    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, tiny, sizeof tiny, &h3, &err));
    ASSERT(h3 != NULL);
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(2u, st.live_generations);
    ASSERT_EQ(two_mib + 1u, st.live_bytes);
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h1, firc_tunsnap_handle_generation(h1), &err));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h3, firc_tunsnap_handle_generation(h3), &err));
    ASSERT(firc_tunsnap_cache_is_clean(cache));
    PASS();
}

TEST cache_limits_two_generations_four_mib_and_serialized_cap(void) {
    const size_t two_mib = (size_t)2u * 1024u * 1024u;
    uint8_t *a = malloc(two_mib);
    uint8_t *b = malloc(two_mib);
    uint8_t *over = malloc(two_mib + 1u);
    if (a == NULL || b == NULL || over == NULL) {
        free(a);
        free(b);
        free(over);
        a = NULL;
        b = NULL;
        over = NULL;
    }
    ASSERT(a != NULL && b != NULL && over != NULL);
    fill_pattern(a, two_mib, 1);
    fill_pattern(b, two_mib, 2);
    fill_pattern(over, two_mib + 1u, 3);
    firc_tunsnap_cache_t *cache = firc_tunsnap_cache_new();
    if (cache == NULL) {
        free(a);
        free(b);
        free(over);
        a = NULL;
        b = NULL;
        over = NULL;
    }
    ASSERT(cache != NULL);
    enum greatest_test_res res = check_cache_limits(cache, a, b, over, two_mib);
    firc_tunsnap_cache_free(cache);
    free(a);
    free(b);
    free(over);
    return res;
}

static enum greatest_test_res check_export_real_memfd(uint8_t *data, uint8_t *readback) {
    const size_t len = 4096;
    fill_pattern(data, len, 7);
    firc_tunsnap_cache_t *cache = firc_tunsnap_cache_new();
    ASSERT(cache != NULL);
    firc_strategy_error_t err;
    firc_tunsnap_handle_t *h = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, data, len, &h, &err));
    ASSERT(h != NULL);
    char tmpl[] = "/tmp/firc_tunsnap_XXXXXX";
    char *dir = tmpdirs_make(tmpl);
    ASSERT(dir != NULL);

    firc_tunsnap_fd_result_t r1;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_export_fd_sys(h, dir, &r1, &err));
    ASSERT(r1.fd >= 0);
    ASSERT_EQ(len, r1.bytes);
    ASSERT_EQ(firc_tunsnap_handle_generation(h), r1.handle_generation);
    uint8_t dg[FIRC_SHA256_DIGEST_LEN];
    firc_tunsnap_handle_digest(h, dg);
    ASSERT_EQ(0, memcmp(dg, r1.digest, sizeof dg));
    ASSERT(write_refused(r1.fd));
    ASSERT(ftruncate(r1.fd, 0) == -1);
    ASSERT(dir_is_empty(dir));
#if defined(__linux__)
    /* Where the runtime supports a sealed memfd the primary transport must be
     * used; otherwise (qemu-user/old headers) the read-only fallback is the
     * defined production behavior. */
    if (runtime_sealed_memfd_expected()) {
        ASSERT(r1.memfd);
        ASSERT(!r1.fallback_used);
        ASSERT_EQ(0, r1.memfd_errno);
    } else {
        ASSERT(!r1.memfd);
        ASSERT(r1.fallback_used);
        ASSERT(r1.memfd_errno != 0);
    }
#endif
    if (r1.memfd) {
        ASSERT(!r1.fallback_used);
        ASSERT_EQ(0, r1.memfd_errno);
#ifdef __linux__
        int seals = fcntl(r1.fd, F_GET_SEALS);
        ASSERT(seals >= 0);
        ASSERT_EQ(0x0f, seals & 0x0f);
#endif
    } else {
        ASSERT(r1.fallback_used);
        ASSERT(r1.memfd_errno != 0);
        errno = 0;
        ASSERT(write(r1.fd, "x", 1) == -1 && errno == EBADF);
    }

    /* A fresh export has its own offset 0 and is unaffected by reads on r1. */
    firc_tunsnap_fd_result_t r2;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_export_fd_sys(h, dir, &r2, &err));
    ASSERT(r2.fd >= 0 && r2.fd != r1.fd);
    uint8_t head[16];
    ASSERT(read_exact_fd(r1.fd, head, sizeof head));
    ASSERT_EQ(0, memcmp(head, data, sizeof head));
    ASSERT(read_exact_fd(r2.fd, readback, len));
    ASSERT_EQ(0, memcmp(readback, data, len));
    ASSERT(read_exact_fd(r1.fd, readback, len - sizeof head));
    ASSERT_EQ(0, memcmp(readback, data + sizeof head, len - sizeof head));
    firc_tunsnap_fd_close(r1.fd);
    firc_tunsnap_fd_close(r2.fd);
    firc_tunsnap_fd_close(-1);
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));

    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h, firc_tunsnap_handle_generation(h), &err));
    ASSERT(firc_tunsnap_cache_is_clean(cache));
    firc_tunsnap_cache_free(cache);
    PASS();
}

TEST export_real_memfd_and_unlinked_fallback_offsets_readonly(void) {
    const size_t len = 4096;
    uint8_t *data = malloc(len);
    uint8_t *readback = malloc(len);
    if (data == NULL || readback == NULL) {
        free(data);
        free(readback);
        data = NULL;
        readback = NULL;
    }
    ASSERT(data != NULL && readback != NULL);
    enum greatest_test_res res = check_export_real_memfd(data, readback);
    free(data);
    free(readback);
    return res;
}

typedef struct hook_ctx {
    int memfd_errno;
    bool memfd_devnull;
    int create_errno;
    int create_calls;
    int open_errno;
    int open_calls;
    int unlink_errno;
    int unlink_calls;
    bool unlink_really_done;
    int fchmod_fail_at;
    int fchmod_calls;
    mode_t fchmod_modes[4];
    ssize_t write_fail_after;
    int write_errno;
    size_t written;
    int write_calls;
    int seal_fail;
    int seal_calls;
    int lseek_fail;
    int lseek_calls;
    int close_calls;
    int created_fds[16];
    int n_created;
    int closed_fds[16];
    int n_closed;
    char last_path[512];
} hook_ctx_t;

static void ctx_init(hook_ctx_t *c) {
    memset(c, 0, sizeof *c);
    c->write_fail_after = -1;
    c->write_errno = ENOSPC;
}

static void ctx_track_fd(hook_ctx_t *c, int fd) {
    if (fd >= 0 && c->n_created < 16) { c->created_fds[c->n_created++] = fd; }
}

static int h_memfd(const char *name, unsigned int flags, void *ud) {
    hook_ctx_t *c = ud;
    (void)name;
    (void)flags;
    if (c->memfd_devnull) {
        int fd = open("/dev/null", O_RDWR);
        ctx_track_fd(c, fd);
        return fd;
    }
    if (c->memfd_errno != 0) {
        errno = c->memfd_errno;
        return -1;
    }
    errno = ENOSYS;
    return -1;
}

static int h_create_temp(const char *dir, char *path, size_t cap, void *ud) {
    hook_ctx_t *c = ud;
    c->create_calls++;
    if (c->create_errno != 0) {
        errno = c->create_errno;
        return -1;
    }
    int n = snprintf(path, cap, "%s/firc-d2-snap-XXXXXX", dir);
    if (n < 0 || (size_t)n >= cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = mkstemp(path);
    if (fd >= 0) {
        snprintf(c->last_path, sizeof c->last_path, "%s", path);
        ctx_track_fd(c, fd);
    }
    return fd;
}

static ssize_t h_write(int fd, const void *buf, size_t len, void *ud) {
    hook_ctx_t *c = ud;
    c->write_calls++;
    if (c->write_fail_after >= 0) {
        size_t allow = (size_t)c->write_fail_after > c->written ? (size_t)c->write_fail_after - c->written : 0u;
        if (allow == 0) {
            errno = c->write_errno;
            return -1;
        }
        if (len > allow) { len = allow; }
    }
    ssize_t n = write(fd, buf, len);
    if (n > 0) { c->written += (size_t)n; }
    return n;
}

static int h_fchmod(int fd, mode_t mode, void *ud) {
    hook_ctx_t *c = ud;
    c->fchmod_calls++;
    if (c->fchmod_calls < 4) { c->fchmod_modes[c->fchmod_calls] = mode; }
    if (c->fchmod_fail_at > 0 && c->fchmod_calls == c->fchmod_fail_at) {
        errno = EPERM;
        return -1;
    }
    return fchmod(fd, mode);
}

static int h_seal(int fd, unsigned int seals, void *ud) {
    hook_ctx_t *c = ud;
    (void)fd;
    (void)seals;
    c->seal_calls++;
    if (c->seal_fail) {
        errno = EPERM;
        return -1;
    }
    errno = ENOSYS;
    return -1;
}

static int h_open_readonly(const char *path, void *ud) {
    hook_ctx_t *c = ud;
    c->open_calls++;
    if (c->open_errno != 0) {
        errno = c->open_errno;
        return -1;
    }
    int fd = open(path, O_RDONLY);
    ctx_track_fd(c, fd);
    return fd;
}

static int h_unlink(const char *path, void *ud) {
    hook_ctx_t *c = ud;
    c->unlink_calls++;
    snprintf(c->last_path, sizeof c->last_path, "%s", path);
    if (c->unlink_errno != 0) {
        errno = c->unlink_errno;
        return -1;
    }
    int rc = unlink(path);
    if (rc == 0) { c->unlink_really_done = true; }
    return rc;
}

static int h_lseek(int fd, off_t off, int whence, void *ud) {
    hook_ctx_t *c = ud;
    c->lseek_calls++;
    if (c->lseek_fail) {
        errno = EINVAL;
        return -1;
    }
    return (int)lseek(fd, off, whence);
}

static int h_close(int fd, void *ud) {
    hook_ctx_t *c = ud;
    c->close_calls++;
    if (fd >= 0 && c->n_closed < 16) { c->closed_fds[c->n_closed++] = fd; }
    return close(fd);
}

static firc_tunsnap_fd_ops_t ctx_ops(hook_ctx_t *c) {
    firc_tunsnap_fd_ops_t ops;
    memset(&ops, 0, sizeof ops);
    ops.memfd_create = h_memfd;
    ops.create_temp = h_create_temp;
    ops.write = h_write;
    ops.fchmod = h_fchmod;
    ops.seal = h_seal;
    ops.open_readonly = h_open_readonly;
    ops.unlink = h_unlink;
    ops.lseek = h_lseek;
    ops.close = h_close;
    ops.ud = c;
    return ops;
}

static bool all_created_closed(hook_ctx_t *c) {
    for (int i = 0; i < c->n_created; i++) {
        if (!fd_is_closed(c->created_fds[i])) { return false; }
    }
    return true;
}

TEST export_injected_fallback_path_modes_and_readonly(void) {
    const size_t len = 300;
    uint8_t data[300];
    uint8_t readback[300];
    fill_pattern(data, sizeof data, 9);
    firc_tunsnap_cache_t *cache = firc_tunsnap_cache_new();
    ASSERT(cache != NULL);
    firc_strategy_error_t err;
    firc_tunsnap_handle_t *h = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, data, len, &h, &err));
    char tmpl[] = "/tmp/firc_tunsnap_fb_XXXXXX";
    char *dir = tmpdirs_make(tmpl);
    ASSERT(dir != NULL);

    hook_ctx_t c;
    ctx_init(&c);
    c.memfd_errno = ENOSYS;
    firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
    firc_tunsnap_fd_result_t r;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
    ASSERT(r.fd >= 0);
    ASSERT(!r.memfd);
    ASSERT(r.fallback_used);
    ASSERT_EQ(ENOSYS, r.memfd_errno);
    ASSERT_EQ(len, r.bytes);
    ASSERT_EQ(1, c.create_calls);
    ASSERT(c.fchmod_calls >= 2);
    ASSERT_EQ((mode_t)0600, c.fchmod_modes[1]);
    ASSERT_EQ((mode_t)0400, c.fchmod_modes[2]);
    ASSERT_EQ(1, c.unlink_calls);
    ASSERT(c.unlink_really_done);
    ASSERT(dir_is_empty(dir));
    errno = 0;
    ASSERT(write(r.fd, "x", 1) == -1 && errno == EBADF);
    ASSERT(read_exact_fd(r.fd, readback, len));
    ASSERT_EQ(0, memcmp(readback, data, len));
    /* A second fresh fallback export has an independent offset at 0. */
    firc_tunsnap_fd_result_t r2;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_export_fd(h, dir, &ops, &r2, &err));
    ASSERT(r2.fd >= 0 && r2.fd != r.fd);
    ASSERT(read_exact_fd(r2.fd, readback, len));
    ASSERT_EQ(0, memcmp(readback, data, len));
    firc_tunsnap_fd_close(r.fd);
    firc_tunsnap_fd_close(r2.fd);
    ASSERT(all_created_closed(&c));
    ASSERT(dir_is_empty(dir));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h, firc_tunsnap_handle_generation(h), &err));
    ASSERT(firc_tunsnap_cache_is_clean(cache));
    firc_tunsnap_cache_free(cache);
    PASS();
}

TEST export_fault_injection_closes_fds_and_cleans_up(void) {
    const size_t len = 128;
    uint8_t data[128];
    fill_pattern(data, sizeof data, 11);
    firc_tunsnap_cache_t *cache = firc_tunsnap_cache_new();
    ASSERT(cache != NULL);
    firc_strategy_error_t err;
    firc_tunsnap_handle_t *h = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire(cache, data, len, &h, &err));
    char tmpl[] = "/tmp/firc_tunsnap_fault_XXXXXX";
    char *dir = tmpdirs_make(tmpl);
    ASSERT(dir != NULL);

    /* memfd ENOSYS -> fallback temp write fails immediately (ENOSPC). */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = ENOSYS;
        c.write_fail_after = 0;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
        ASSERT_EQ(1, c.create_calls);
        ASSERT_EQ(1, c.write_calls);
        ASSERT(c.close_calls >= 1);
        ASSERT(c.unlink_calls >= 1);
        ASSERT(all_created_closed(&c));
        ASSERT(dir_is_empty(dir));
    }
    /* Partial temp write then ENOSPC. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = EPERM;
        c.write_fail_after = 10;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT(c.written >= 10);
        ASSERT(all_created_closed(&c));
        ASSERT(dir_is_empty(dir));
    }
    /* Fallback fchmod(0400) failure. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = ENOSYS;
        c.fchmod_fail_at = 2;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT_EQ(2, c.fchmod_calls);
        ASSERT(all_created_closed(&c));
        ASSERT(dir_is_empty(dir));
    }
    /* memfd created but sealing fails: close memfd, never fallback. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_devnull = true;
        c.seal_fail = 1;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT_EQ(1, c.seal_calls);
        ASSERT_EQ(0, c.create_calls);
        ASSERT_EQ(1, c.close_calls);
        ASSERT(all_created_closed(&c));
    }
    /* Fallback open_readonly failure. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = ENOSYS;
        c.open_errno = EACCES;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT_EQ(1, c.open_calls);
        ASSERT(all_created_closed(&c));
        ASSERT(dir_is_empty(dir));
    }
    /* Fallback unlink failure: all FDs closed, path left behind cleaned by test. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = ENOSYS;
        c.unlink_errno = EIO;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT(c.unlink_calls >= 1);
        ASSERT(all_created_closed(&c));
        ASSERT(c.last_path[0] != '\0');
        ASSERT_EQ(0, unlink(c.last_path));
        ASSERT(dir_is_empty(dir));
    }
    /* lseek failure on fallback writer. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = ENOSYS;
        c.lseek_fail = 1;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT(c.lseek_calls >= 1);
        ASSERT(all_created_closed(&c));
        ASSERT(dir_is_empty(dir));
    }
    /* Both memfd and fallback creation fail with FD exhaustion errno. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = EMFILE;
        c.create_errno = EMFILE;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_IO, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT_EQ(1, c.create_calls);
        ASSERT_EQ(0, c.close_calls);
        ASSERT(all_created_closed(&c));
    }
    /* Failure never damages the handle; normal fallback still works. */
    {
        hook_ctx_t c;
        ctx_init(&c);
        c.memfd_errno = ENOSYS;
        firc_tunsnap_fd_ops_t ops = ctx_ops(&c);
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_OK, firc_tunsnap_export_fd(h, dir, &ops, &r, &err));
        ASSERT(r.fd >= 0);
        uint8_t rb[128];
        ASSERT(read_exact_fd(r.fd, rb, sizeof rb));
        ASSERT_EQ(0, memcmp(rb, data, sizeof data));
        firc_tunsnap_fd_close(r.fd);
        ASSERT(all_created_closed(&c));
        ASSERT(dir_is_empty(dir));
    }
    /* Invalid/inactive handle and NULL dir/ops validation. */
    {
        firc_tunsnap_fd_result_t r;
        ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsnap_export_fd(NULL, dir, NULL, &r, &err));
        ASSERT_EQ(-1, r.fd);
        uint64_t gen = firc_tunsnap_handle_generation(h);
        ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h, gen, &err));
        ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsnap_export_fd(h, dir, NULL, &r, &err));
        ASSERT_EQ(-1, r.fd);
        ASSERT(firc_tunsnap_cache_is_clean(cache));
    }
    firc_tunsnap_cache_free(cache);
    PASS();
}

#ifndef FIRC_TUNSNAP_TEST_MINIMAL
TEST handle_from_host_matches_published_static_compat_snapshot(void) {
    firc_strategy_snapshot_host_t *host = strat_test_host(STRAT_TEST_D2_DOC);
    ASSERT(host != NULL);
    const uint8_t *hb = NULL;
    size_t hlen = 0;
    ASSERT(firc_strategy_snapshot_host_bytes(host, &hb, &hlen));
    ASSERT(hb != NULL && hlen > FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
    ASSERT(!firc_strategy_snapshot_host_bytes(NULL, &hb, &hlen));
    ASSERT(firc_strategy_snapshot_host_bytes(host, &hb, &hlen));

    firc_tunsnap_cache_t *cache = firc_tunsnap_cache_new();
    ASSERT(cache != NULL);
    firc_strategy_error_t err;
    firc_tunsnap_handle_t *h1 = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire_host(cache, host, &h1, &err));
    ASSERT(h1 != NULL);
    ASSERT_EQ(hlen, firc_tunsnap_handle_len(h1));
    size_t blen = 0;
    const uint8_t *b = firc_tunsnap_handle_bytes(h1, &blen);
    ASSERT(b != NULL && blen == hlen);
    ASSERT_EQ(0, memcmp(b, hb, hlen));
    uint8_t expect[FIRC_SHA256_DIGEST_LEN];
    firc_sha256(hb, hlen, expect);
    uint8_t got[FIRC_SHA256_DIGEST_LEN];
    firc_tunsnap_handle_digest(h1, got);
    ASSERT_EQ(0, memcmp(got, expect, sizeof expect));

    firc_tunsnap_handle_t *h2 = NULL;
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_acquire_host(cache, host, &h2, &err));
    ASSERT(h2 == h1);
    ASSERT_EQ(2u, firc_tunsnap_handle_refcount(h1));
    firc_tunsnap_cache_stats_t st;
    firc_tunsnap_cache_stats(cache, &st);
    ASSERT_EQ(1u, st.live_generations);
    ASSERT_EQ(hlen, st.live_bytes);
    ASSERT_EQ(1u, st.dedupes);

    /* Decode the retained bytes: static compat is applied after decode, never
     * baked into the bytes; applying the same overlay reproduces the host. */
    firc_snapshot_t decoded;
    memset(&decoded, 0, sizeof decoded);
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(b, blen, &decoded, &err));
    bool found_d2_pre = false;
    for (size_t i = 0; i < decoded.count; i++) {
        if (decoded.entries[i].source == FIRC_SOURCE_EXTERNAL_D2) {
            ASSERT(decoded.entries[i].valid);
            ASSERT(decoded.entries[i].compatible);
            ASSERT_STR_EQ("", decoded.entries[i].unavailable_reason);
            found_d2_pre = true;
        }
    }
    ASSERT(found_d2_pre);
    firc_strategy_snapshot_apply_static_compat(&decoded);
    const firc_snapshot_t *published = firc_strategy_snapshot_host_snapshot(host);
    ASSERT(published != NULL);
    ASSERT_EQ(published->abi_version, decoded.abi_version);
    ASSERT_EQ(published->count, decoded.count);
    size_t d2_checked = 0;
    for (size_t i = 0; i < decoded.count; i++) {
        const firc_snapshot_entry_t *a = &decoded.entries[i];
        const firc_snapshot_entry_t *p = &published->entries[i];
        ASSERT_STR_EQ(p->id, a->id);
        ASSERT_EQ(0, memcmp(p->id_digest, a->id_digest, 32));
        ASSERT_EQ((int)p->engine, (int)a->engine);
        ASSERT_EQ((int)p->source, (int)a->source);
        ASSERT_EQ(p->protocols, a->protocols);
        ASSERT_EQ(p->valid, a->valid);
        ASSERT_EQ(p->compatible, a->compatible);
        ASSERT_STR_EQ(p->unavailable_reason, a->unavailable_reason);
        ASSERT_STR_EQ(p->name, a->name);
        ASSERT_STR_EQ(p->description, a->description);
        ASSERT_EQ(p->n_tags, a->n_tags);
        for (size_t t = 0; t < p->n_tags; t++) { ASSERT_STR_EQ(p->tags[t], a->tags[t]); }
        if (p->source == FIRC_SOURCE_BUILTIN_D1) {
            ASSERT_EQ(p->d1.protocols, a->d1.protocols);
            ASSERT_EQ(p->d1.slot, a->d1.slot);
        } else {
            ASSERT(a->compatible);
            ASSERT_STR_EQ("", a->unavailable_reason);
            ASSERT_EQ(p->canonical_len, a->canonical_len);
            ASSERT_EQ(0, memcmp(p->canonical, a->canonical, a->canonical_len));
            d2_checked++;
        }
    }
    ASSERT_EQ(1u, d2_checked);
    firc_snapshot_free(&decoded);

    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h1, firc_tunsnap_handle_generation(h1), &err));
    ASSERT_EQ(1u, firc_tunsnap_handle_refcount(h1));
    ASSERT_EQ(FIRC_OK, firc_tunsnap_cache_release(cache, h2, firc_tunsnap_handle_generation(h2), &err));
    ASSERT(firc_tunsnap_cache_is_clean(cache));
    firc_tunsnap_handle_t *bad = NULL;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_tunsnap_cache_acquire_host(cache, NULL, &bad, &err));
    ASSERT(bad == NULL);
    ASSERT_EQ(FIRC_STRATEGY_ERROR_OTHER, err.kind);
    firc_tunsnap_cache_free(cache);
    firc_strategy_snapshot_host_free(host);
    PASS();
}
#endif

static void teardown(void *ud) {
    (void)ud;
    tmpdirs_sweep();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    GREATEST_SET_TEARDOWN_CB(teardown, NULL);
    RUN_TEST(cache_content_key_dedupe_refcount_and_generation_safety);
    RUN_TEST(cache_limits_two_generations_four_mib_and_serialized_cap);
    RUN_TEST(export_real_memfd_and_unlinked_fallback_offsets_readonly);
    RUN_TEST(export_injected_fallback_path_modes_and_readonly);
    RUN_TEST(export_fault_injection_closes_fds_and_cleans_up);
#ifndef FIRC_TUNSNAP_TEST_MINIMAL
    RUN_TEST(handle_from_host_matches_published_static_compat_snapshot);
#endif
    GREATEST_MAIN_END();
}
