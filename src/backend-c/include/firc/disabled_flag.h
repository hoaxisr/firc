#ifndef FIRC_DISABLED_FLAG_H
#define FIRC_DISABLED_FLAG_H

#include <stdbool.h>

/* The package's disabled flag sampled once at daemon startup. Later creating or
 * removing the file does not change the sampled value. */
typedef struct firc_disabled_snapshot {
    bool disabled;
} firc_disabled_snapshot_t;

/* Reads firc_disabled_path() once. A present entry, including a symlink, is
 * disabled; only ENOENT is enabled. Any other lstat error counts as disabled:
 * starting self-management when the operator may have disabled it is worse.
 * S99firc uses shell -e, which follows symlinks, so a dangling symlink is
 * disabled here but absent there. AWGM must create a regular marker file. */
firc_disabled_snapshot_t firc_disabled_snapshot_read(void);

#endif
