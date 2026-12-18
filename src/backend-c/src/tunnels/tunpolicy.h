#ifndef FIRC_TUNNELS_TUNPOLICY_H
#define FIRC_TUNNELS_TUNPOLICY_H

#include <stddef.h>
#include <sys/types.h>

#include "firc/policy_file.h"

/*
 * Injectable filesystem seam for the minimal .policy tombstone writer.
 * Every callback returns like the POSIX call it replaces (-1 and errno on
 * failure).  NULL callbacks in a table mean "use the real system call"; an
 * entirely NULL table is equivalent to firc_policy_fs_sys.
 */
typedef struct firc_policy_fs {
    void *ud;
    int (*open)(void *ud, const char *path, int flags, mode_t mode);
    ssize_t (*write)(void *ud, int fd, const void *buf, size_t n);
    int (*fsync)(void *ud, int fd);
    int (*close)(void *ud, int fd);
    int (*rename)(void *ud, const char *from, const char *to);
    int (*unlink)(void *ud, const char *path);
} firc_policy_fs_t;

extern const firc_policy_fs_t firc_policy_fs_sys;

/*
 * Same as firc_policy_write_tombstone with explicit filesystem hooks (tests).
 * fs == NULL or any NULL callback inside fs uses the real system call.
 * On every pre-rename failure the temp file is removed (if it was created by
 * this call); O_EXCL guarantees a pre-existing file at the temp name is never
 * unlinked.  On DURABILITY_UNKNOWN the new file is left in place and no
 * unlink/rename-back is attempted.
 */
firc_policy_io_result_t firc_policy_write_tombstone_ops(const char *path, const firc_policy_fs_t *fs,
                                                        firc_policy_io_result_t *out, char *why,
                                                        size_t why_cap);

#endif /* FIRC_TUNNELS_TUNPOLICY_H */
