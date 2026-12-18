#ifndef FIRC_POLICY_FILE_H
#define FIRC_POLICY_FILE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Shared .policy file v1 constants and minimal TOMBSTONE writer (PR-6 WP2).
 *
 * The full format (dsypolicy_io.c in tunvless) is binary little-endian:
 *
 *   "DSPL", version u16 = 1, flags u16 (bit0 CLEARED, bit1 TOMBSTONE; other
 *   bits rejected), token_len u8 (0..15) + token, baseline_n u16 (<=256) +
 *   baseline IDs, entries_n u32 (<=1024), intro_n u32 (<=128), entries,
 *   intro ledger, trailing CRC32 (IEEE, reflected 0xEDB88320, init/final
 *   xor 0xFFFFFFFF -- the same CRC as legacy dsymem.c).
 *
 * The minimal canonical TOMBSTONE for a stopped auto clear is 23 bytes:
 * the 19-byte header with flags = TOMBSTONE|CLEARED and empty
 * token/baseline/entries/intro, followed by its 4-byte CRC32.  The backend
 * never parses .policy and never knows the D1 catalog: it only writes these
 * 23 bytes atomically.  The child accepts the tombstone as a valid empty
 * policy file and initialises the baseline from the current D1 descriptors.
 */

#define FIRC_POLICY_MAGIC "DSPL"
#define FIRC_POLICY_MAGIC_LEN 4u
#define FIRC_POLICY_VERSION 1u
#define FIRC_POLICY_FLAG_CLEARED 0x0001u
#define FIRC_POLICY_FLAG_TOMBSTONE 0x0002u
#define FIRC_POLICY_FLAGS_KNOWN (FIRC_POLICY_FLAG_CLEARED | FIRC_POLICY_FLAG_TOMBSTONE)
#define FIRC_POLICY_FILE_MAX (16u * 1024u * 1024u)
/* 19 header bytes (4 magic, 2 version, 2 flags, 1 token_len, 2 baseline_n,
 * 4 entries_n, 4 intro_n) + 4 CRC bytes. */
#define FIRC_POLICY_TOMBSTONE_FILE_SIZE 23u

/*
 * Result of a durable atomic policy-file write.  The rename boundary is part
 * of the contract:
 *   OK                 -- temp written, fsync(temp), close, rename and
 *                         fsync(parent directory) all succeeded;
 *   FAILED             -- a step before rename failed (or rename failed);
 *                         the temp file was removed if it was created and the
 *                         target path is unchanged (old file still there);
 *   DURABILITY_UNKNOWN -- rename succeeded but fsync(dir) (or opening the
 *                         directory) failed.  The NEW file is already visible
 *                         at path in this runtime; the old inode is replaced
 *                         and is not guaranteed to be recoverable.  Callers
 *                         must not claim the old file is intact, must not
 *                         delete/rename back the new file, and should retry
 *                         the full temp+rename+fsync(dir) cycle;
 *   INVAL              -- invalid arguments / path too long; no I/O attempted.
 */
typedef enum firc_policy_io_result {
    FIRC_POLICY_IO_OK = 0,
    FIRC_POLICY_IO_FAILED = 1,
    FIRC_POLICY_IO_DURABILITY_UNKNOWN = 2,
    FIRC_POLICY_IO_INVAL = 3
} firc_policy_io_result_t;

#define POLICY_IO_OK FIRC_POLICY_IO_OK
#define POLICY_IO_FAILED FIRC_POLICY_IO_FAILED
#define POLICY_IO_DURABILITY_UNKNOWN FIRC_POLICY_IO_DURABILITY_UNKNOWN
#define POLICY_IO_INVAL FIRC_POLICY_IO_INVAL

/* CRC32 of data (IEEE, reflected 0xEDB88320, init/final ~0). */
uint32_t firc_policy_crc32(const uint8_t *data, size_t len);

/* Writes the 23 canonical tombstone bytes into out (must hold 23 bytes); returns 23. */
size_t firc_policy_tombstone_encode(uint8_t out[FIRC_POLICY_TOMBSTONE_FILE_SIZE]);

/*
 * Atomically writes the minimal canonical TOMBSTONE to path:
 *   <path>.tmp.<pid>.<tid> (0600, O_CREAT|O_EXCL|O_CLOEXEC) -> write ->
 *   fsync(temp) -> close -> rename(temp, path) -> fsync(parent dir).
 * Both fsync results are checked.  `out`, `why` and `why_cap` are optional;
 * *out receives the returned result and why receives a short NUL-terminated
 * reason on failure (empty on OK).  Never loops/polls beyond EINTR retries.
 */
firc_policy_io_result_t firc_policy_write_tombstone(const char *path, firc_policy_io_result_t *out,
                                                   char *why, size_t why_cap);

#endif /* FIRC_POLICY_FILE_H */
