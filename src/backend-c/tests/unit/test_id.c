#include "greatest.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>

#include "firc/id.h"
#include "firc/subparse.h"

static struct rlimit g_saved;

static bool no_more_fds(void) {
    if (getrlimit(RLIMIT_NOFILE, &g_saved) != 0) { return false; }
    int probe = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (probe < 0) { return false; }
    close(probe);
    struct rlimit low = {(rlim_t)probe, g_saved.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &low) != 0) { return false; }
    int again = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (again >= 0) {
        close(again);
        setrlimit(RLIMIT_NOFILE, &g_saved);
        return false;
    }
    return errno == EMFILE;
}

static void fds_again(void) { setrlimit(RLIMIT_NOFILE, &g_saved); }

/* Catches: an unreadable /dev/urandom handed out as the zero id instead of an error. */
TEST a_random_id_that_cannot_be_read_is_an_error(void) {
    firc_id_t id = {{1, 2, 3, 4}};
    ASSERT(no_more_fds());
    firc_err_t err = firc_id_random(&id);
    fds_again();
    ASSERT_EQ(FIRC_ERR_SYS, err);
    ASSERT_EQ(FIRC_OK, firc_id_random(&id));
    ASSERT_FALSE(firc_id_is_zero(id));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(a_random_id_that_cannot_be_read_is_an_error);
    GREATEST_MAIN_END();
}
