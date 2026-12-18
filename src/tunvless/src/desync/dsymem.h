#ifndef STEER_DSYMEM_H
#define STEER_DSYMEM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DSY_MEM_MAX 46
#define DSYMEM_MAX_CONCURRENT 2
#define DSYMEM_TTL_S (24 * 3600)

#define DSYMEM_TOKEN_MAX 15
#define DSYMEM_HOST_MAX 253

struct dsy_mem;

enum dsy_proto { DSY_TCP = 0, DSY_QUIC = 1 };

struct dsy_top {
    char host[DSYMEM_HOST_MAX + 1];
    uint8_t id;
    uint32_t wins, losses;
    uint64_t at;
    uint8_t proto;
    bool closed;
};

struct dsy_mem *dsymem_new(size_t max_entries);
void dsymem_free(struct dsy_mem *m);
bool dsymem_epoch_token(struct dsy_mem *m, const char *token);
void dsymem_token(struct dsy_mem *m, char out[DSYMEM_TOKEN_MAX + 1]);
void dsymem_clear(struct dsy_mem *m);
size_t dsymem_recent(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s);
size_t dsymem_take_changed(struct dsy_mem *m, struct dsy_top *out, size_t cap, uint64_t now_s);
size_t dsymem_keys(struct dsy_mem *m, uint64_t now_s);
int dsymem_top(struct dsy_mem *m, enum dsy_proto p, const char *sni, struct dsy_top *out, uint64_t now_s);
int dsymem_rank(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t *order, int cap, uint64_t now_s);
void dsymem_record(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                   uint32_t latency_ms, const char *reason, uint64_t now_s);
void dsymem_record_host(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                        uint32_t latency_ms, const char *reason, uint64_t now_s);
void dsymem_record_learn(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, int success,
                         uint32_t latency_ms, const char *reason, uint64_t now_s, int host_only);
int dsymem_learned(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint64_t now_s, uint8_t *id);
int dsymem_sweep(struct dsy_mem *m, enum dsy_proto p, const char *sni, int ncat, uint8_t *order, int cap,
                 uint64_t now_s);
int dsymem_peek(struct dsy_mem *m, enum dsy_proto p, const char *sni, uint8_t id, double *score, uint64_t now_s);
size_t dsymem_count(struct dsy_mem *m);
int dsymem_load(struct dsy_mem *m, const char *path, uint64_t now_s);
int dsymem_save_due(struct dsy_mem *m, const char *path, uint64_t now_monotonic_s, uint64_t now_wall_s,
                    int force);
int dsymem_acquire(struct dsy_mem *m, enum dsy_proto p, const char *sni);
void dsymem_release(struct dsy_mem *m, enum dsy_proto p, const char *sni);
bool dsymem_closed(struct dsy_mem *m, const char *sni, int ncat, uint64_t now_s);
void dsymem_fb_silent(struct dsy_mem *m, const char *sni, uint64_t now_s);
bool dsymem_fb_silent_on(struct dsy_mem *m, const char *sni);
void dsymem_fb_silent_reset(struct dsy_mem *m);


/* ---- Strict read-only .desync v3 import (additive; legacy API untouched) ----
 *
 * dsymem_import_read() validates a legacy .desync v3 file (the exact format
 * and validation rules of legacy dsymem_load/decode, including TTL drops) and
 * streams the result to visitor callbacks without reading the whole file,
 * without allocating a temporary struct dsy_mem and without writing anything.
 *
 * The file is opened O_RDONLY|O_CLOEXEC only (no temp/rename/chmod/utimes;
 * bytes and mtime are unchanged; atime may be updated by the kernel/read on
 * normal mounts -- the O_RDONLY|O_CLOEXEC contract is kept, see map G-10).
 * Two passes over the same fd with one fixed 16 KiB buffer + an 8 KiB
 * duplicate-key index (one 24 KiB work block total, independent of file
 * size):
 *   pass 1: magic/version/header bounds, size (< 32 MiB), whole-file CRC32,
 *           EOF, fstat/path stat fingerprint checks;
 *   pass 2: full structural validation + callbacks.  Callbacks are only
 *           invoked after pass 1 has validated size and CRC32.  Structural
 *           errors/change during read may still abort pass 2; in that case
 *           dsymem_import_read() returns non-OK, the `end` callback is NOT
 *           invoked and the caller MUST discard everything it staged from
 *           earlier callbacks (no production publication on failure).
 * Visitor buffers (token/key/hosts/reason) are reused/NUL-terminated and
 * only valid for the duration of the callback; copy what you keep.
 *
 * Return codes:
 *   OK          fully decoded, trailer/fstat/EOF rechecked, end() called;
 *   MISSING     open failed with ENOENT or ENOTDIR;
 *   IO          open/fstat/read/stat syscall failure, allocation failure, or
 *               the file changed/was replaced during reading;
 *   TOO_LARGE   file size >= DSYMEM_IMPORT_FILE_MAX (32 MiB) or header entry
 *               count > DSYMEM_IMPORT_MAX_ENTRIES (1024);
 *   UNSUPPORTED magic is "DSYM" but version != 3;
 *   INVALID     bad arguments, non-regular file, or bad magic;
 *   CORRUPT     truncated/short data, CRC mismatch, invalid field/limits,
 *               duplicate key or slot ID, NUL in a string, or trailing bytes;
 *   ABORTED     a visitor callback returned non-zero.
 * `why` (optional) receives a short reason on any non-OK result.
 *
 * Callback order for a valid file: token (always, even empty), then for each
 * non-expired entry: entry, slot (wire order), entry_end; expired entries
 * call dropped (not error) and skip entry/slot; end(dropped_any) is called
 * once after all checks succeeded.  Slot IDs are delivered raw (0..45) with
 * proto derived from the key prefix ("quic|" => DSY_QUIC, else DSY_TCP);
 * filtering unknown/out-of-range slots (e.g. QUIC > 24) is the caller's job.
 * ewma_ms is exactly ewma_us / 1000.0 as legacy v3 decode.
 */
#define DSYMEM_IMPORT_FILE_MAX (32u << 20)
#define DSYMEM_IMPORT_MAX_ENTRIES 1024u
#define DSYMEM_IMPORT_BUF 16384u

enum dsymem_import_status {
    DSYM_IMPORT_OK = 0,
    DSYM_IMPORT_MISSING = 1,
    DSYM_IMPORT_IO = 2,
    DSYM_IMPORT_TOO_LARGE = 3,
    DSYM_IMPORT_UNSUPPORTED = 4,
    DSYM_IMPORT_INVALID = 5,
    DSYM_IMPORT_CORRUPT = 6,
    DSYM_IMPORT_ABORTED = 7
};

struct dsymem_import_visitor {
    int (*token)(void *ud, const char *token);
    int (*entry)(void *ud, const char *key, uint64_t updated, uint64_t switched,
                 const char *const *hosts, size_t nhosts);
    int (*slot)(void *ud, const char *key, enum dsy_proto proto, uint8_t slot, uint32_t s, uint32_t n,
                double ewma_ms, uint32_t ewma_us, const char *reason);
    int (*entry_end)(void *ud, const char *key);
    void (*dropped)(void *ud, const char *key);
    void (*end)(void *ud, int dropped_any);
};

/*
 * Optional test hooks.  alloc/free replace malloc/free for the single 24 KiB
 * work block (set both to use them, both NULL for malloc/free).  between_passes is
 * called after pass 1 CRC/stat validation and before pass 2; after_decode is
 * called after pass 2 decoding and before the final trailer/EOF/fstat check.
 * All hooks receive hooks->ud.
 */
struct dsymem_import_hooks {
    void *ud;
    void *(*alloc)(void *ud, size_t size);
    void (*free)(void *ud, void *ptr);
    void (*between_passes)(void *ud);
    void (*after_decode)(void *ud);
};

enum dsymem_import_status dsymem_import_read(const char *path, uint64_t now_s,
                                             const struct dsymem_import_visitor *visitor, void *ud,
                                             char *why, size_t why_cap);
enum dsymem_import_status dsymem_import_read_hooks(const char *path, uint64_t now_s,
                                                    const struct dsymem_import_visitor *visitor,
                                                    void *ud, const struct dsymem_import_hooks *hooks,
                                                    char *why, size_t why_cap);

#endif
