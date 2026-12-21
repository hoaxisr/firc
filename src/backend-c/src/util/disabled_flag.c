#include "firc/disabled_flag.h"

#include <errno.h>
#include <sys/stat.h>

#include "firc/paths.h"

bool firc_disabled_flag_present(void)
{
    struct stat st;
    if (stat(firc_disabled_path(), &st) == 0) { return true; }
    return errno != ENOENT;
}
