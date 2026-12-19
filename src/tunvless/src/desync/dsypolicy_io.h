#ifndef STEER_DSYPOLICY_IO_H
#define STEER_DSYPOLICY_IO_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "firc/policy_file.h"

/*
 * .policy format v1 codec, strict streaming reader, canonical streaming
 * encoder, shared TOMBSTONE encoder and the bounded COW saver thread
 * (PR-6 WP2).
 *
 * The module is self-contained: it has no dependency on PR-1 descriptors,
 * WP1 policy internals, cJSON, libyaml or wolfSSL.  IDs are opaque byte
 * slices.  Unknown-ID filtering is a caller concern (pol_io_doc_filter_unknown
 * is an optional in-place helper that drops unknown baseline/stat IDs and
 * entries left without stats, reporting diagnostics; it is not corruption).
 *
 * Wire format v1 (all integers little-endian, strings length + bytes without
 * embedded NUL, trailing CRC32 over all preceding bytes):
 *
 *   magic[4] = "DSPL"; version u16 = 1;
 *   flags u16 = bit0 CLEARED | bit1 TOMBSTONE (other bits rejected;
 *               TOMBSTONE requires CLEARED and empty token/baseline/entries/
 *               intro);
 *   token_len u8 (0..15) + token;
 *   baseline_n u16 (<= POLICY_MAX_BASELINE) + { id_len u8 (1..POLICY_ID_MAX)
 *       + id[id_len] } strictly ascending by id;
 *   entries_n u32 (<= POLICY_MAX_ENTRIES);
 *   intro_n u32 (<= POLICY_MAX_INTRO_KEYS);
 *   entries: key_len u16 (1..POLICY_KEY_MAX) + key (no NUL), updated u64,
 *       switched u64, hosts_n u8 (<= POLICY_HOSTS_MAX) + { host_len u8
 *       (1..POLICY_HOSTKEY_MAX) + host }, stats_n u16
 *       (1..POLICY_FORMAT_MAX_STATS) + { id_len u8 (1..POLICY_ID_MAX) + id,
 *       s u32, n u32 (n > 0, s <= n), ewma_u32 u32 (microseconds, v3
 *       rounding), reason_len u8 (< POLICY_REASON_MAX) + reason };
 *       entries strictly ascending by key; stats strictly ascending by id;
 *       hosts preserve order without duplicates; no NUL bytes anywhere in
 *       strings/IDs;
 *   intro: proto u8 (0 TCP, 1 QUIC), route_len u8 (<= 15) + route,
 *       host_len u8 (1..253) + host, tried_n u16 (<= POLICY_MAX_INTRO_IDS) +
 *       { id_fp u64 } strictly ascending; intro strictly ascending by
 *       (proto, route, host);
 *   CRC32 u32 (IEEE, reflected 0xEDB88320, init/final xor 0xFFFFFFFF, same as
 *       legacy dsymem.c).
 *
 * EWMA: encoded as (uint32)(ewma_ms * 1000.0 + 0.5), saturated to
 * 0xFFFFFFFF, matching legacy dsymem.c v3 exactly; decoded as ewma_u32 /
 * 1000.0.  NaN/negative inputs encode as 0.  Every u32 round-trips exactly.
 *
 * Streaming reader (R-15 / MIPS peak):
 *   - open(O_RDONLY|O_CLOEXEC), fstat regular file, size >= 23 and
 *     <= POLICY_FILE_MAX (16 MiB); no full-file allocation;
 *   - pass 1: fixed POLICY_IO_BUF (16 KiB) buffer, magic/version/flags/header
 *     bounds and whole-file CRC32 (trailer read separately), fstat + path
 *     stat fingerprint checks and EOF/trailing checks;
 *   - pass 2: fixed 16 KiB buffer, full structural/ordering/bounds validation
 *     into a bounded staging pool (default POLICY_IO_STAGING_CAP = 4 MiB,
 *     expected to match the WP1 live pool cap; caller may pass a smaller
 *     cap), body CRC re-check against pass 1, trailer re-check, after-decode
 *     hook, final fstat/path stat/EOF check.  No state is published on
 *     failure: *out is zeroed and staging is freed.  A change during read,
 *     short read, trailing byte or file > POLICY_FILE_MAX is rejected
 *     (BAD/TOO_LARGE).
 *   - peak dynamic memory: one 16 KiB read context + staging arena
 *     (<= staging_cap, counting chunk headers) via the supplied allocator.
 *     No full-file buffer is ever allocated; staging strings/IDs are copied
 *     into the staging arena and NUL-terminated (len fields remain
 *     authoritative for opaque IDs).
 *
 * Canonical encoder:
 *   - streaming pol_io_writer_t with incremental CRC, explicit little-endian
 *     writers, POLICY_FILE_MAX enforcement before emitting each chunk;
 *   - pol_io_writer_encode_doc()/pol_io_encode_doc() validate canonical
 *     ordering (baseline by id, entries by key, stats by id, intro by
 *     (proto,route,host), tried ascending) and emit header+body+CRC;
 *   - on validation/emit failure the stream may contain a partial prefix;
 *     callers (the saver) unlink the temp file and never rename it.
 *
 * TOMBSTONE: minimal 23-byte canonical file (flags TOMBSTONE|CLEARED, empty
 * token/baseline/entries/intro, CRC).  Byte-identical to backend
 * firc_policy_tombstone_encode() in firc/policy_file.h.
 *
 * Saver thread:
 *   - one optional pthread per auto process, hard stack cap
 *     POLICY_SAVER_STACK (64 KiB): pthread attr is set to
 *     POLICY_SAVER_STACK_ATTR (60 KiB) so the runtime-observed stack
 *     including TLS/pthread overhead stays <= 64 KiB (observed 64,288 B on
 *     Alpine/musl aarch64); libc implementations whose runtime
 *     PTHREAD_STACK_MIN exceeds 60 KiB (glibc aarch64/mips/mipsel: 128 KiB)
 *     raise the requested attr to that libc floor; one 16 KiB streaming
 *     buffer + bounded path/temp metadata (<= 8 KiB), no per-save heap
 *     allocation, snapshot memory is owned by the provider within
 *     POLICY_SNAPSHOT_CAP (1 MiB);
 *   - request/clear-barrier/cancel are O(1) flag+cond signal, never I/O;
 *     wait_initial/wait_gen/stop are blocking and must be called from the
 *     startup/control/worker thread, never the event loop;
 *   - saves are serialized off-lock; requests coalesce; dirty is retained on
 *     failure; non-forced requests obey save_interval_ms (default 600 s);
 *   - clear barrier: snapshots with gen < clear_gen are discarded (never
 *     written/renamed); in-flight stale writes are aborted pre-rename with
 *     temp cleanup; wait_gen(clear_gen) returns OK only after a save with
 *     gen >= clear_gen completed fsync(dir) successfully;
 *   - pre-rename failure (temp open/write/encode/finish/fsync/close/rename)
 *     -> FIRC_POLICY_IO_FAILED, temp unlinked (if created), target unchanged;
 *     rename succeeded + dir open/fsync failed -> FIRC_POLICY_IO_DURABILITY_UNKNOWN,
 *     new file left visible, old inode gone, dirty retained, retry repeats
 *     the full cycle;
 *   - snapshot provider owns immutable snapshot memory and obeyes
 *     POLICY_SNAPSHOT_CAP (1 MiB) for retained versions; when cap pressure
 *     occurs caller may call pol_io_saver_cancel() to abort the in-flight
 *     pre-rename write and retry later;
 *   - stop(final_save) joins the thread before return; final_save performs a
 *     forced save of the latest snapshot and returns its result; temp files
 *     are always cleaned before the thread exits; the saver never reads
 *     .policy.
 */

#define POLICY_FILE_MAX FIRC_POLICY_FILE_MAX
#define POLICY_TOKEN_MAX 15u
#define POLICY_MAX_BASELINE 256u
#define POLICY_ID_MAX 128u
#define POLICY_ID_CANON_LEN 67u /* real PR-1 IDs: "d1:"/"d2:" + 64 lowercase hex */
#define POLICY_MAX_ENTRIES 1024u
#define POLICY_MAX_INTRO_KEYS 128u
#define POLICY_MAX_INTRO_IDS 32u
#define POLICY_KEY_MAX 288u
#define POLICY_HOSTS_MAX 8u
#define POLICY_HOSTKEY_MAX 95u
#define POLICY_INTRO_HOST_MAX 253u
#define POLICY_REASON_MAX 24u /* wire reason_len is < 24 */
#define POLICY_FORMAT_MAX_STATS 1024u /* structural format bound, not a candidate cap */
#define POLICY_IO_BUF 16384u
#define POLICY_IO_STAGING_CAP (4u * 1024u * 1024u)
#define POLICY_SNAPSHOT_CAP (1u * 1024u * 1024u)
#define POLICY_SAVE_INTERVAL_S 600u
#define POLICY_SAVER_STACK (64u * 1024u) /* hard cap on saver thread stack */
/* Requested pthread attr size leaves headroom for runtime TLS/pthread
 * overhead so the observed stack stays under POLICY_SAVER_STACK. */
#define POLICY_SAVER_STACK_ATTR (60u * 1024u)
#define POLICY_IO_PATH_MAX 4096u

/* ---- allocator and decoded staging document ---------------------------- */

/* Custom allocator pair: set both callbacks to use it, or leave both NULL
 * for malloc/free (a half-filled pair is ignored and defaults are used). */
typedef struct pol_io_alloc {
    void *ctx;
    void *(*alloc)(void *ctx, size_t size);
    void (*free)(void *ctx, void *ptr);
} pol_io_alloc_t;

typedef struct pol_io_id {
    const uint8_t *data; /* NUL-terminated copy in staging; opaque ID bytes */
    uint8_t len;         /* 1..POLICY_ID_MAX */
} pol_io_id_t;

typedef struct pol_io_stat {
    pol_io_id_t id;
    uint32_t s;
    uint32_t n;
    uint32_t ewma_us; /* exact wire value */
    double ewma_ms;   /* ewma_us / 1000.0 */
    const char *reason; /* NUL-terminated staging copy */
    uint8_t reason_len; /* 0..POLICY_REASON_MAX-1 */
} pol_io_stat_t;

typedef struct pol_io_entry {
    const char *key; /* NUL-terminated staging copy */
    uint16_t key_len;
    uint64_t updated;
    uint64_t switched;
    uint8_t hosts_n;
    const char *hosts[POLICY_HOSTS_MAX]; /* NUL-terminated staging copies, order preserved */
    uint8_t host_len[POLICY_HOSTS_MAX];
    uint16_t stats_n;
    pol_io_stat_t *stats;
} pol_io_entry_t;

typedef struct pol_io_intro {
    uint8_t proto; /* 0 = TCP, 1 = QUIC */
    const uint8_t *route; /* NUL-terminated staging copy; may be empty */
    uint8_t route_len;
    const char *host; /* NUL-terminated staging copy */
    uint8_t host_len; /* 1..253 */
    uint16_t tried_n;
    const uint64_t *tried;
} pol_io_intro_t;

typedef struct pol_io_doc {
    uint16_t version;
    uint16_t flags;
    const char *token; /* NUL-terminated staging copy; "" when empty */
    uint8_t token_len;
    uint16_t baseline_n;
    pol_io_id_t *baseline;
    uint32_t entries_n;
    pol_io_entry_t *entries;
    uint32_t intro_n;
    pol_io_intro_t *intro;
    /* Private staging ownership; treat as read-only. */
    pol_io_alloc_t alloc;
    void *pool_head;
    size_t pool_total;
    size_t pool_cap;
} pol_io_doc_t;

/* Frees all staging chunks and zeroes *doc.  NULL-safe. */
void pol_io_doc_free(pol_io_doc_t *doc);

/* ---- streaming writer / canonical encoder ------------------------------ */

/*
 * Emit callback: return 0 on success, nonzero on failure (errno preserved in
 * errno and recorded in writer.emit_errno).  The writer never allocates.
 */
typedef int (*pol_io_emit_fn)(void *ctx, const uint8_t *data, size_t len);

typedef struct pol_io_writer {
    pol_io_emit_fn emit;
    void *ctx;
    uint32_t crc;      /* internal running CRC state */
    uint64_t total;    /* bytes emitted so far (including CRC once finished) */
    uint32_t max_size; /* hard cap, never above POLICY_FILE_MAX */
    int failed;
    int over_limit;
    int emit_errno;
    int finished;
} pol_io_writer_t;

void pol_io_writer_init(pol_io_writer_t *w, pol_io_emit_fn emit, void *ctx);
/* Like init but with a lower cap (for tests/embedded callers); values above
 * POLICY_FILE_MAX are clamped to POLICY_FILE_MAX. */
void pol_io_writer_init_limit(pol_io_writer_t *w, pol_io_emit_fn emit, void *ctx, uint32_t max_size);
void pol_io_writer_bytes(pol_io_writer_t *w, const void *data, size_t len);
void pol_io_writer_u8(pol_io_writer_t *w, uint8_t v);
void pol_io_writer_u16(pol_io_writer_t *w, uint16_t v);
void pol_io_writer_u32(pol_io_writer_t *w, uint32_t v);
void pol_io_writer_u64(pol_io_writer_t *w, uint64_t v);
/* Appends the 4-byte little-endian CRC32 trailer, marks finished.  Returns 0
 * on success, -1 on failure (w->failed, errno = EFBIG on size overflow or
 * emit_errno on emit failure). */
int pol_io_writer_finish(pol_io_writer_t *w);

/* Validate + encode a complete canonical document through an existing writer
 * (including CRC trailer/finish).  Returns 0 or -1. */
int pol_io_writer_encode_doc(pol_io_writer_t *w, const pol_io_doc_t *doc);
int pol_io_writer_encode_tombstone(pol_io_writer_t *w);

/* Convenience wrappers over a fresh writer bound to emit(ctx).  Return 0/-1. */
int pol_io_encode_doc(const pol_io_doc_t *doc, pol_io_emit_fn emit, void *ctx);
int pol_io_encode_tombstone(pol_io_emit_fn emit, void *ctx);
/* Encodes the canonical minimal TOMBSTONE into out (cap must be >= 23);
 * sets *out_len and returns 0, or -1 when cap is too small. */
int pol_io_encode_tombstone_buf(uint8_t *out, size_t cap, size_t *out_len);

/* EWMA helpers matching legacy dsymem.c v3 exactly. */
uint32_t pol_io_ewma_encode(double ewma_ms);
double pol_io_ewma_decode(uint32_t ewma_us);

/* Whole-buffer CRC32 helper (same algorithm as wire trailer). */
uint32_t pol_io_crc32(const uint8_t *data, size_t len);

/* ---- strict streaming reader ------------------------------------------- */

typedef struct pol_io_read_hooks {
    void *ud;
    /* Test seams: called after pass 1 CRC/stat validation and before pass 2;
     * and after pass 2 decoding and before the final fstat/stat/EOF checks.
     * A file mutation/replacement there must make the read fail. */
    void (*between_passes)(void *ud);
    void (*after_decode)(void *ud);
} pol_io_read_hooks_t;

typedef struct pol_io_read_opts {
    const pol_io_alloc_t *alloc; /* NULL => malloc/free */
    size_t staging_cap;          /* 0 => POLICY_IO_STAGING_CAP */
    const pol_io_read_hooks_t *hooks; /* optional test hooks */
} pol_io_read_opts_t;

typedef enum pol_io_read_result {
    POL_IO_READ_OK = 0,
    POL_IO_READ_MISSING,   /* ENOENT/ENOTDIR */
    POL_IO_READ_IO,        /* open/fstat/read/stat syscall failure */
    POL_IO_READ_TOO_LARGE, /* file > POLICY_FILE_MAX, or staging > cap */
    POL_IO_READ_BAD,       /* magic/version/flags/CRC/structure/ordering/limits/change/trailing */
    POL_IO_READ_OOM,       /* allocator failure */
    POL_IO_READ_SINK,      /* a stream callback rejected the document */
    POL_IO_READ_INVAL      /* bad arguments */
} pol_io_read_result_t;

/*
 * Reads and validates a .policy file into staging.  On failure *out is
 * zeroed, staging is freed and why receives a short reason (optional).
 * On success *out owns staging; call pol_io_doc_free() when done (after any
 * optional pol_io_doc_filter_unknown call).
 */
pol_io_read_result_t pol_io_read_file(const char *path, const pol_io_read_opts_t *opts,
                                      pol_io_doc_t *out, char *why, size_t why_cap);

/*
 * Streaming load variant for bounded-memory runtimes: runs the same two-pass
 * validation and CRC checks but emits one header, one entry and one intro at a
 * time instead of retaining the whole decoded document in staging.  Pointers
 * and arrays passed to a callback are valid only for the duration of that
 * callback; the callback must copy or consume them before returning.
 * opts->staging_cap bounds the transient per-item staging arena (default
 * POLICY_IO_STAGING_CAP; one valid entry is far below that).  A callback
 * nonzero return stops the read with why preserved and POL_IO_READ_SINK.
 */
typedef struct pol_io_stream_ops {
    void *ud;
    int (*header)(void *ud, const char *token, uint16_t flags,
                  const pol_io_id_t *baseline, size_t baseline_n,
                  uint32_t entries_n, uint32_t intro_n,
                  char *why, size_t why_cap);
    int (*entry)(void *ud, const pol_io_entry_t *e, char *why, size_t why_cap);
    int (*intro)(void *ud, const pol_io_intro_t *it, char *why, size_t why_cap);
    int (*finish)(void *ud, char *why, size_t why_cap);
} pol_io_stream_ops_t;

pol_io_read_result_t pol_io_read_stream_file(const char *path, const pol_io_read_opts_t *opts,
                                             const pol_io_stream_ops_t *ops,
                                             char *why, size_t why_cap);

typedef int (*pol_io_id_known_fn)(void *ud, const uint8_t *id, size_t len);

typedef struct pol_io_filter_diag {
    size_t baseline_dropped;
    size_t stats_dropped;
    size_t entries_dropped; /* entries removed because no stats remained */
} pol_io_filter_diag_t;

/*
 * In-place filter of unknown opaque IDs (not corruption, no error):
 *   - baseline IDs for which known() returns 0 are removed;
 *   - stat IDs for which known() returns 0 are removed from each entry;
 *   - entries with no remaining stats are removed.
 * Order of remaining items is preserved.  TOMBSTONE/empty docs are unchanged.
 * known == NULL keeps everything.  Diagnostics (optional) are accumulated.
 */
void pol_io_doc_filter_unknown(pol_io_doc_t *doc, pol_io_id_known_fn known, void *ud,
                               pol_io_filter_diag_t *diag);

/* ---- COW saver snapshot provider + bounded saver thread ---------------- */

/* Opaque immutable snapshot reference owned by the provider (WP1 policy).
 * The provider defines `struct pol_io_snapshot` privately in its own
 * translation unit; the saver only passes the pointer back to its callbacks. */
typedef struct pol_io_snapshot pol_io_snapshot_t;

typedef struct pol_io_snapshot_ops {
    void *ctx;
    /*
     * Acquire the current immutable snapshot and its policy generation.
     * Called from the saver thread without any saver lock held.  Returns NULL
     * if no snapshot is available.  The handle stays valid until release().
     * Provider must be thread-safe (short lock inside) and must present
     * snapshots with nondecreasing generation.
     */
    pol_io_snapshot_t *(*acquire)(void *ctx, uint64_t *gen);
    void (*release)(void *ctx, pol_io_snapshot_t *snap);
    /*
     * Stream the complete canonical .policy file (header, entries, intro and
     * CRC trailer) through w, e.g. via pol_io_writer_encode_doc() or
     * pol_io_writer_encode_tombstone().  Must call exactly one finish path so
     * w->finished is set; returns 0 on success, nonzero to abort the save
     * (pre-rename FIRC_POLICY_IO_FAILED, old file intact).  No file I/O.
     */
    int (*encode)(void *ctx, pol_io_snapshot_t *snap, pol_io_writer_t *w);
} pol_io_snapshot_ops_t;

/* Injectable filesystem seam for saver fault tests (NULL => real syscalls). */
typedef struct pol_io_saver_fs {
    void *ud;
    int (*open)(void *ud, const char *path, int flags, mode_t mode);
    ssize_t (*write)(void *ud, int fd, const void *buf, size_t n);
    int (*fsync)(void *ud, int fd);
    int (*close)(void *ud, int fd);
    int (*rename)(void *ud, const char *from, const char *to);
    int (*unlink)(void *ud, const char *path);
} pol_io_saver_fs_t;

typedef struct pol_io_saver_config {
    const char *path;            /* target .policy path (must fit POLICY_IO_PATH_MAX) */
    pol_io_snapshot_ops_t snaps; /* provider callbacks */
    const pol_io_saver_fs_t *fs; /* NULL => real POSIX filesystem */
    uint32_t save_interval_ms;   /* 0 => POLICY_SAVE_INTERVAL_S * 1000 */
    size_t snapshot_cap;         /* 0 => POLICY_SNAPSHOT_CAP; provider accounting budget */
} pol_io_saver_config_t;

typedef struct pol_io_saver_status {
    firc_policy_io_result_t result;
    uint64_t gen;         /* generation of the last completed attempt */
    uint64_t durable_gen; /* generation of the last fully durable (OK) save */
    int err_no;
    char why[160];
} pol_io_saver_status_t;

typedef struct pol_io_saver pol_io_saver_t;

pol_io_saver_t *pol_io_saver_create(const pol_io_saver_config_t *cfg, char *why, size_t why_cap);
/* Starts the single saver thread and requests the initial forced save.
 * Returns 0 on success, -1 with why on failure. */
int pol_io_saver_start(pol_io_saver_t *s, char *why, size_t why_cap);
/* O(1), nonblocking: request a save.  force != 0 saves immediately; force == 0
 * coalesces and obeys the save interval.  Safe from any thread. */
void pol_io_saver_request(pol_io_saver_t *s, int force);
/* O(1), nonblocking: raise the clear barrier to clear_gen (monotonic).  Any
 * snapshot with gen < clear_gen is discarded, in-flight stale writes are
 * aborted before rename, and a save of a snapshot with gen >= clear_gen is
 * forced.  Caller must publish a snapshot with gen >= clear_gen before or
 * with this call. */
void pol_io_saver_clear_barrier(pol_io_saver_t *s, uint64_t clear_gen);
/* O(1): ask the saver to abort an in-flight pre-rename save (temp unlinked,
 * old file intact), e.g. on POLICY_SNAPSHOT_CAP pressure. */
void pol_io_saver_cancel(pol_io_saver_t *s);
/* Blocking (startup/control thread only): wait for the initial save attempt
 * to complete; returns its result and fills *st when non-NULL. */
firc_policy_io_result_t pol_io_saver_wait_initial(pol_io_saver_t *s, pol_io_saver_status_t *st);
/* Blocking (startup/control thread only): wait until the durable/clear
 * barrier outcome for min_gen is known.  Returns OK when a save with
 * gen >= min_gen completed fsync(dir) successfully; otherwise the failure
 * result (FAILED vs DURABILITY_UNKNOWN) of the attempt at/above min_gen. */
firc_policy_io_result_t pol_io_saver_wait_gen(pol_io_saver_t *s, uint64_t min_gen,
                                              pol_io_saver_status_t *st);
/* Completed non-discarded save attempts so far (monotonic).  Useful to wait
 * for a retry after a failure: capture attempts(), request/clear, then
 * wait_attempt(s, seq + 1, &st). */
uint64_t pol_io_saver_attempts(pol_io_saver_t *s);
/* Blocking: wait until at least min_attempts attempts completed, then return
 * the last attempt's status. */
firc_policy_io_result_t pol_io_saver_wait_attempt(pol_io_saver_t *s, uint64_t min_attempts,
                                                  pol_io_saver_status_t *st);
/* Nonblocking status snapshot. */
void pol_io_saver_get_status(pol_io_saver_t *s, pol_io_saver_status_t *st);
/* Observed saver thread stack size (pthread_getattr_np on Linux), 0 if unknown. */
size_t pol_io_saver_stack_bytes(const pol_io_saver_t *s);
size_t pol_io_saver_snapshot_cap(const pol_io_saver_t *s);
size_t pol_io_saver_buffer_bytes(const pol_io_saver_t *s);

/*
 * Stop the saver thread and join it before returning.  final_save != 0
 * performs one final forced save of the current snapshot (even if the dirty
 * flag was clean) and returns its result; final_save == 0 just lets an
 * in-flight attempt finish and exits, returning OK.  why receives the
 * failure reason (empty on OK).  Idempotent; safe on a never-started saver.
 */
firc_policy_io_result_t pol_io_saver_stop(pol_io_saver_t *s, int final_save, char *why,
                                          size_t why_cap);
/* Stops (without a final save if still running) and frees the saver. */
void pol_io_saver_destroy(pol_io_saver_t *s);

#endif /* STEER_DSYPOLICY_IO_H */
