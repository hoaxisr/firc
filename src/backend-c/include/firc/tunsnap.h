#ifndef FIRC_TUNSNAP_H
#define FIRC_TUNSNAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "firc/err.h"
#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"
#include "firc/strategy_snapshot_host.h"

/*
 * Supervisor-owned immutable PR-1 snapshot byte handles (B-4 foundation).
 *
 * One cache belongs to the supervisor process.  Each handle owns exactly one
 * copy of the exact serialized PR-1 snapshot bytes plus its length and SHA-256
 * content digest; identical bytes dedupe to the same handle by additive
 * refcount (no per-tunnel/per-launch byte copy).  The cache is fixed-size:
 * at most FIRC_TUNSNAP_CACHE_MAX_GENERATIONS (2) live generations and at most
 * FIRC_TUNSNAP_CACHE_MAX_BYTES (4 MiB) serialized bytes, each handle at most
 * FIRC_TUNSNAP_MAX_BYTES (2 MiB, the PR-1 maximum).  A third generation or an
 * over-budget handle is refused explicitly (structured SET_LIMIT) before any
 * allocation/state change; running tunnels are unaffected.
 *
 * Handle generations are monotonic and never reused.  Release checks the
 * handle slot and expected generation; foreign, stale and double releases are
 * rejected without underflow.  All handles remain valid pointers (embedded in
 * the cache) while the cache lives, so stale pointers can be rejected with a
 * generation check instead of dereferencing freed memory.  The cache itself
 * is not internally locked: the supervisor calls it from its loop thread or
 * under the tunadmit admission lock.  The cache must outlive every admit
 * controller that retains handle refs from it.
 *
 * The cache does not own any admission ledger and does not re-encode or
 * validate PR-1 snapshot contents; callers validate the exact bytes once with
 * firc_strategy_snapshot_estimate()/decode() and retain them here untouched.
 */

#define FIRC_TUNSNAP_MAX_BYTES FIRC_STRATEGY_SERIALIZED_MAX_BYTES
#define FIRC_TUNSNAP_CACHE_MAX_GENERATIONS 2u
#define FIRC_TUNSNAP_CACHE_MAX_BYTES ((size_t)4u * 1024u * 1024u)

/* Agreed child FD number used by supervisor integration (`firc_tunsup`). */
#define FIRC_TUNSNAP_CHILD_FD 198

typedef struct firc_tunsnap_cache firc_tunsnap_cache_t;
typedef struct firc_tunsnap_handle firc_tunsnap_handle_t;

typedef struct firc_tunsnap_cache_stats {
    size_t live_generations;
    size_t max_generations;
    size_t live_bytes;
    size_t max_bytes;
    size_t live_refs;
    uint64_t next_generation;
    uint64_t acquires;
    uint64_t retains;
    uint64_t dedupes;
    uint64_t releases;
    uint64_t generations_freed;
    uint64_t rejected_releases;
    uint64_t limit_refusals;
} firc_tunsnap_cache_stats_t;

firc_tunsnap_cache_t *firc_tunsnap_cache_new(void);

/* Frees any still-live handle byte buffers (callers should release all refs and
 * observe firc_tunsnap_cache_is_clean() before freeing; no state outlives). */
void firc_tunsnap_cache_free(firc_tunsnap_cache_t *cache);

/*
 * Acquires a handle over an exact copy of bytes[0..len) (len 1..2 MiB).  If
 * identical content already has a live handle, its refcount is incremented
 * and the same pointer is returned with no copy and no new generation.
 * Otherwise a new generation is created if both cache limits allow, else the
 * call fails with FIRC_ERR_LIMIT / kind SET_LIMIT before allocating.  On
 * failure *out is NULL.  err is optional and always cleared on entry.
 */
firc_err_t firc_tunsnap_cache_acquire(firc_tunsnap_cache_t *cache, const uint8_t *bytes, size_t len,
                                      firc_tunsnap_handle_t **out, firc_strategy_error_t *err);

/*
 * Integration helper: acquire a handle over the host's retained exact PR-1
 * serialized bytes without re-encoding or repacking (only the SHA-256 content
 * key is computed).  Static compatibility ordering: the host publishes
 * firc_strategy_snapshot_apply_static_compat(decode(bytes)); the retained
 * bytes are the exact PR-1 catalog encode, so a consumer decoding them must
 * apply the same static-compatibility overlay before consulting `compatible`
 * (never trust wire compatibility for build availability).  A test in
 * test_tunsnap verifies decode(host bytes)+static_compat equals the published
 * host snapshot.  The host must outlive this call; the cache copies bytes once
 * (deduped thereafter across tunnels/launches).
 */
static inline firc_err_t firc_tunsnap_cache_acquire_host(firc_tunsnap_cache_t *cache,
                                                         const firc_strategy_snapshot_host_t *host,
                                                         firc_tunsnap_handle_t **out,
                                                         firc_strategy_error_t *err) {
    if (out != NULL) { *out = NULL; }
    const uint8_t *bytes = NULL;
    size_t len = 0;
    if (host == NULL || !firc_strategy_snapshot_host_bytes(host, &bytes, &len)) {
        if (err != NULL) { firc_strategy_error_clear(err); }
        firc_strategy_error_set(err, FIRC_STRATEGY_ERROR_OTHER, "snapshot-host",
                                "snapshot host serialized bytes are not available");
        return FIRC_ERR_INVAL;
    }
    return firc_tunsnap_cache_acquire(cache, bytes, len, out, err);
}

/*
 * Adds one reference to an existing live handle.  expected_generation must
 * match the handle's current generation; foreign/stale/inactive handles are
 * rejected without changing refcounts.  *out receives the same pointer.
 */
firc_err_t firc_tunsnap_cache_retain(firc_tunsnap_cache_t *cache,
                                     const firc_tunsnap_handle_t *handle,
                                     uint64_t expected_generation, firc_tunsnap_handle_t **out,
                                     firc_strategy_error_t *err);

/*
 * Drops one reference.  expected_generation must match the handle's current
 * generation.  The byte buffer is freed deterministically when the last
 * reference is dropped (slot becomes inactive; its monotonic generation is
 * not reused).  Foreign, stale, mismatched-generation and double releases are
 * rejected without underflow; the cache remains unchanged.
 */
firc_err_t firc_tunsnap_cache_release(firc_tunsnap_cache_t *cache,
                                      const firc_tunsnap_handle_t *handle,
                                      uint64_t expected_generation, firc_strategy_error_t *err);

/* Borrowed immutable handle accessors (valid while the handle is active). */
bool firc_tunsnap_handle_is_active(const firc_tunsnap_handle_t *handle);
size_t firc_tunsnap_handle_len(const firc_tunsnap_handle_t *handle);
const uint8_t *firc_tunsnap_handle_bytes(const firc_tunsnap_handle_t *handle, size_t *out_len);
void firc_tunsnap_handle_digest(const firc_tunsnap_handle_t *handle,
                                uint8_t out[FIRC_SHA256_DIGEST_LEN]);
uint64_t firc_tunsnap_handle_generation(const firc_tunsnap_handle_t *handle);
size_t firc_tunsnap_handle_refcount(const firc_tunsnap_handle_t *handle);

/* Deterministic cache iteration in slot order over active generations. */
size_t firc_tunsnap_cache_count(const firc_tunsnap_cache_t *cache);
const firc_tunsnap_handle_t *firc_tunsnap_cache_at(const firc_tunsnap_cache_t *cache, size_t index);
bool firc_tunsnap_cache_is_clean(const firc_tunsnap_cache_t *cache);
void firc_tunsnap_cache_stats(const firc_tunsnap_cache_t *cache, firc_tunsnap_cache_stats_t *out);

/*
 * Fresh read-only inherited-FD view over the handle's exact bytes.  Each call
 * creates an independent FD at offset 0 (no shared mutable name/offset; the
 * handle bytes are never modified):
 *   - primary: memfd_create("firc-d2-snapshot", MFD_CLOEXEC|MFD_ALLOW_SEALING),
 *     full write, F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_SEAL, lseek 0;
 *   - fallback: pre-filled read-only unlinked temp file in fallback_dir
 *     (default "/tmp" when fallback_dir is NULL/empty): unique name, mode 0600
 *     while writing, fchmod 0400, fresh O_RDONLY FD at offset 0, unlink()
 *     immediately, writer closed.  No path is returned or passed in argv, and
 *     no pipe/concurrent writer is used.
 * Every failure path closes every FD it opened (including through injected
 * hooks) and unlinks any still-linked temp path before returning.  The caller
 * owns the returned FD and must close it (see firc_tunsnap_fd_close); after a
 * successful spawn the parent closes its transient instance while the child
 * owns only the duplicated child FD.
 *
 * ops may be NULL for real syscalls; any non-NULL function pointer overrides
 * that single primitive (tests inject memfd/write/fchmod/seal/open/unlink/
 * lseek/close failures and fallback paths).  fallback_dir is ignored for
 * memfd.  out is required and zeroed on entry; out->fd is -1 on failure.
 */
typedef struct firc_tunsnap_fd_ops {
    int (*memfd_create)(const char *name, unsigned int flags, void *ud);
    int (*create_temp)(const char *dir, char *path, size_t cap, void *ud);
    ssize_t (*write)(int fd, const void *buf, size_t len, void *ud);
    int (*fchmod)(int fd, mode_t mode, void *ud);
    int (*seal)(int fd, unsigned int seals, void *ud);
    int (*open_readonly)(const char *path, void *ud);
    int (*unlink)(const char *path, void *ud);
    int (*lseek)(int fd, off_t off, int whence, void *ud);
    int (*close)(int fd, void *ud);
    void *ud;
} firc_tunsnap_fd_ops_t;

typedef struct firc_tunsnap_fd_result {
    int fd; /* -1 on failure */
    bool memfd; /* used sealed memfd */
    bool fallback_used; /* memfd refused; unlinked read-only temp file used */
    int memfd_errno; /* errno from memfd_create when fallback was attempted, else 0 */
    size_t bytes;
    uint64_t handle_generation;
    uint8_t digest[FIRC_SHA256_DIGEST_LEN];
} firc_tunsnap_fd_result_t;

firc_err_t firc_tunsnap_export_fd(const firc_tunsnap_handle_t *handle, const char *fallback_dir,
                                  const firc_tunsnap_fd_ops_t *ops,
                                  firc_tunsnap_fd_result_t *out, firc_strategy_error_t *err);

/* Convenience wrapper using real syscalls (ops == NULL). */
firc_err_t firc_tunsnap_export_fd_sys(const firc_tunsnap_handle_t *handle, const char *fallback_dir,
                                      firc_tunsnap_fd_result_t *out, firc_strategy_error_t *err);

/* Closes fd when >= 0; ignores negative values. */
void firc_tunsnap_fd_close(int fd);

#endif /* FIRC_TUNSNAP_H */
