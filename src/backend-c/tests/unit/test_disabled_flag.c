#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "greatest.h"

#include "firc/disabled_flag.h"
#include "firc/paths.h"

static char g_dir[64];
static char g_flag[128];
static char g_other[96];

static int fixture(void)
{
    snprintf(g_dir, sizeof g_dir, "/tmp/firc_disabled_flag_XXXXXX");
    if (mkdtemp(g_dir) == NULL) { return -1; }
    snprintf(g_flag, sizeof g_flag, "%s/disabled", g_dir);
    snprintf(g_other, sizeof g_other, "%s/other", g_dir);
    return setenv("FIRC_DISABLED", g_flag, 1);
}

static void teardown(void)
{
    unlink(g_flag);
    unlink(g_other);
    rmdir(g_dir);
    unsetenv("FIRC_DISABLED");
}

static int touch(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) { return -1; }
    return close(fd);
}

TEST disabled_flag_path_follows_the_package_scripts_variable(void)
{
    ASSERT_EQ(0, fixture());
    ASSERT_STR_EQ(g_flag, firc_disabled_path());
    unsetenv("FIRC_DISABLED");
    ASSERT_STR_EQ(FIRC_DISABLED_PATH, firc_disabled_path());
    teardown();
    PASS();
}

TEST disabled_flag_absent_then_present(void)
{
    ASSERT_EQ(0, fixture());
    ASSERT_FALSE(firc_disabled_flag_present());
    ASSERT_EQ(0, touch(g_flag));
    ASSERT(firc_disabled_flag_present());
    teardown();
    PASS();
}

TEST disabled_flag_dangling_symlink_is_absent_like_the_init_script(void)
{
    ASSERT_EQ(0, fixture());
    ASSERT_EQ(0, symlink(g_other, g_flag));
    ASSERT_FALSE(firc_disabled_flag_present());
    ASSERT_EQ(0, touch(g_other));
    ASSERT(firc_disabled_flag_present());
    teardown();
    PASS();
}

TEST disabled_flag_unreadable_path_counts_as_present(void)
{
    ASSERT_EQ(0, fixture());
    ASSERT_EQ(0, touch(g_other));
    snprintf(g_flag, sizeof g_flag, "%s/disabled", g_other);
    ASSERT_EQ(0, setenv("FIRC_DISABLED", g_flag, 1));
    ASSERT(firc_disabled_flag_present());
    teardown();
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(disabled_flag_path_follows_the_package_scripts_variable);
    RUN_TEST(disabled_flag_absent_then_present);
    RUN_TEST(disabled_flag_dangling_symlink_is_absent_like_the_init_script);
    RUN_TEST(disabled_flag_unreadable_path_counts_as_present);
    GREATEST_MAIN_END();
}
