#include "firc/disabled_flag.h"

#include <errno.h>
#include <sys/stat.h>

#include "firc/paths.h"

firc_disabled_snapshot_t firc_disabled_snapshot_read(void)
{
    const firc_disabled_snapshot_t enabled = {.disabled = false};
    const firc_disabled_snapshot_t disabled = {.disabled = true};
    const char *path = firc_disabled_path();
    struct stat st;
    if (lstat(path, &st) == 0) { return disabled; }
    return errno == ENOENT ? enabled : disabled;
}
