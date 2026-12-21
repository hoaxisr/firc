#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "greatest.h"

#include "firc/disabled_flag.h"
#include "firc/paths.h"

static char g_dir[64];
static char g_flag[128];

static int fixture(void)
{
    snprintf(g_dir, sizeof g_dir, "/tmp/firc_disabled_flag_XXXXXX");
    if (mkdtemp(g_dir) == NULL) { return -1; }
    snprintf(g_flag, sizeof g_flag, "%s/disabled", g_dir);
    return setenv("FIRC_DISABLED", g_flag, 1);
}

static void teardown(void)
{
    unlink(g_flag);
    rmdir(g_dir);
    unsetenv("FIRC_DISABLED");
}

TEST disabled_flag_uses_the_package_scripts_environment_variable(void)
{
    ASSERT_EQ(0, fixture());
    ASSERT_STR_EQ(g_flag, firc_disabled_path());
    teardown();
    PASS();
}

/* Catches: a snapshot that follows later creates/removes instead of sampling startup. */
TEST disabled_flag_is_latched_at_start(void)
{
    ASSERT_EQ(0, fixture());

    firc_disabled_snapshot_t before = firc_disabled_snapshot_read();
    ASSERT_FALSE(before.disabled);
    int fd = open(g_flag, O_WRONLY | O_CREAT | O_EXCL, 0644);
    ASSERT(fd >= 0);
    close(fd);
    ASSERT_FALSE(before.disabled);
    ASSERT(firc_disabled_snapshot_read().disabled);

    firc_disabled_snapshot_t while_present = firc_disabled_snapshot_read();
    ASSERT_EQ(0, unlink(g_flag));
    ASSERT(while_present.disabled);
    ASSERT_FALSE(firc_disabled_snapshot_read().disabled);

    teardown();
    PASS();
}

/* Catches: only a regular file counting, or a dangling symlink looking absent. */
TEST disabled_flag_counts_a_symlink_entry(void)
{
    ASSERT_EQ(0, fixture());
    char target[160];
    snprintf(target, sizeof target, "%s/missing", g_dir);
    ASSERT_EQ(0, symlink(target, g_flag));
    ASSERT(firc_disabled_snapshot_read().disabled);
    teardown();
    PASS();
}

/* Catches: an unreadable answer treated as enabled instead of failing closed. */
TEST disabled_flag_treats_indeterminate_path_as_disabled(void)
{
    ASSERT_EQ(0, fixture());
    ASSERT_EQ(0, rmdir(g_dir));
    char blocker[128];
    snprintf(blocker, sizeof blocker, "%s-blocker", g_dir);
    int fd = open(blocker, O_WRONLY | O_CREAT | O_EXCL, 0644);
    ASSERT(fd >= 0);
    close(fd);
    snprintf(g_flag, sizeof g_flag, "%s/disabled", blocker);
    ASSERT_EQ(0, setenv("FIRC_DISABLED", g_flag, 1));
    errno = 0;
    ASSERT(firc_disabled_snapshot_read().disabled);
    unlink(blocker);
    unsetenv("FIRC_DISABLED");
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(disabled_flag_uses_the_package_scripts_environment_variable);
    RUN_TEST(disabled_flag_is_latched_at_start);
    RUN_TEST(disabled_flag_counts_a_symlink_entry);
    RUN_TEST(disabled_flag_treats_indeterminate_path_as_disabled);
    GREATEST_MAIN_END();
}
