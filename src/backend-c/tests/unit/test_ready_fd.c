#include "greatest.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "firc/ready_fd.h"

TEST parse_accepts_only_plain_decimal_numbers(void)
{
    int fd = -1;
    ASSERT_EQ(FIRC_OK, firc_ready_fd_parse("3", &fd));
    ASSERT_EQ(3, fd);
    ASSERT_EQ(FIRC_OK, firc_ready_fd_parse("42", &fd));
    ASSERT_EQ(42, fd);
    ASSERT_EQ(FIRC_OK, firc_ready_fd_parse("007", &fd));
    ASSERT_EQ(7, fd);

    const char *bad[] = {"", "-1", "+3", " 3", "3 ", "3x", "1.0", "999999999999999999999999"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        fd = -7;
        ASSERT_EQ_FMTm(bad[i], FIRC_ERR_INVAL, firc_ready_fd_parse(bad[i], &fd), "%d");
        ASSERT_EQ(-7, fd);
    }
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ready_fd_parse("3", NULL));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ready_fd_parse(NULL, &fd));
    PASS();
}

TEST init_owns_descriptor_with_cloexec_and_nonblocking(void)
{
    int p[2];
    ASSERT_EQ(0, pipe(p));
    firc_ready_fd_t ready = {.fd = -1};

    ASSERT_EQ(FIRC_OK, firc_ready_fd_init(&ready, p[1]));
    ASSERT_EQ(p[1], ready.fd);
    int fd_flags = fcntl(p[1], F_GETFD);
    ASSERT(fd_flags >= 0);
    ASSERT(fd_flags & FD_CLOEXEC);
    int status_flags = fcntl(p[1], F_GETFL);
    ASSERT(status_flags >= 0);
    ASSERT(status_flags & O_NONBLOCK);

    firc_ready_fd_close(&ready);
    ASSERT_EQ(-1, ready.fd);
    ASSERT_EQ(-1, fcntl(p[1], F_GETFD));
    ASSERT_EQ(EBADF, errno);
    /* A second close is a no-op, and signalling a closed channel is an explicit error. */
    firc_ready_fd_close(&ready);
    ASSERT_EQ(FIRC_ERR_CLOSED, firc_ready_fd_signal(&ready));
    close(p[0]);
    PASS();
}

TEST init_rejects_standard_closed_and_read_only_descriptors(void)
{
    firc_ready_fd_t ready = {.fd = 123};
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ready_fd_init(&ready, 0));
    ASSERT_EQ(-1, ready.fd);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ready_fd_init(&ready, 1));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ready_fd_init(&ready, 2));

    int p[2];
    ASSERT_EQ(0, pipe(p));
    /* Read-only end: rejected and closed because init already took ownership. */
    ASSERT_EQ(FIRC_ERR_INVAL, firc_ready_fd_init(&ready, p[0]));
    ASSERT_EQ(-1, ready.fd);
    ASSERT_EQ(-1, fcntl(p[0], F_GETFD));
    ASSERT_EQ(EBADF, errno);
    close(p[1]);

    int spare = dup(0);
    ASSERT(spare >= 3);
    ASSERT_EQ(0, close(spare));
    firc_err_t err = firc_ready_fd_init(&ready, spare);
    ASSERT(err != FIRC_OK);
    ASSERT_EQ(-1, ready.fd);
    PASS();
}

TEST signal_writes_exactly_one_byte_then_closes(void)
{
    int p[2];
    ASSERT_EQ(0, pipe(p));
    firc_ready_fd_t ready = {.fd = -1};
    ASSERT_EQ(FIRC_OK, firc_ready_fd_init(&ready, p[1]));

    ASSERT_EQ(FIRC_OK, firc_ready_fd_signal(&ready));
    ASSERT_EQ(-1, ready.fd);
    char buf[8];
    ASSERT_EQ(1, read(p[0], buf, sizeof(buf)));
    ASSERT_EQ('1', buf[0]);
    ASSERT_EQ(0, read(p[0], buf, sizeof(buf)));
    ASSERT_EQ(-1, fcntl(p[1], F_GETFD));
    ASSERT_EQ(EBADF, errno);
    ASSERT_EQ(FIRC_ERR_CLOSED, firc_ready_fd_signal(&ready));
    firc_ready_fd_close(&ready);
    close(p[0]);
    PASS();
}

TEST signal_does_not_block_when_the_pipe_is_full(void)
{
    int p[2];
    ASSERT_EQ(0, pipe(p));
    firc_ready_fd_t ready = {.fd = -1};
    ASSERT_EQ(FIRC_OK, firc_ready_fd_init(&ready, p[1]));

    char chunk[4096];
    memset(chunk, 'x', sizeof(chunk));
    for (;;) {
        ssize_t n = write(p[1], chunk, sizeof(chunk));
        if (n < 0) {
            ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);
            break;
        }
    }
    ASSERT_EQ(FIRC_ERR_AGAIN, firc_ready_fd_signal(&ready));
    ASSERT_EQ(-1, ready.fd);
    ASSERT_EQ(-1, fcntl(p[1], F_GETFD));
    ASSERT_EQ(EBADF, errno);
    close(p[0]);
    PASS();
}

TEST signal_with_closed_reader_does_not_die_from_sigpipe(void)
{
    pid_t pid = fork();
    ASSERT(pid >= 0);
    if (pid == 0) {
        (void)signal(SIGPIPE, SIG_DFL);
        int p[2];
        if (pipe(p) != 0) { _exit(10); }
        firc_ready_fd_t ready = {.fd = -1};
        if (firc_ready_fd_init(&ready, p[1]) != FIRC_OK) { _exit(11); }
        if (close(p[0]) != 0) { _exit(12); }
        firc_err_t err = firc_ready_fd_signal(&ready);
        if (err != FIRC_ERR_IO) { _exit(13); }
        if (fcntl(p[1], F_GETFD) != -1 || errno != EBADF) { _exit(14); }
        _exit(0);
    }
    int status = 0;
    ASSERT_EQ(pid, waitpid(pid, &status, 0));
    ASSERT(WIFEXITED(status));
    ASSERT_EQ_FMTm("write to a closed pipe must fail with EPIPE, not kill the caller", 0,
                   WEXITSTATUS(status), "%d");
    PASS();
}

TEST close_without_signal_leaves_no_byte(void)
{
    int p[2];
    ASSERT_EQ(0, pipe(p));
    firc_ready_fd_t ready = {.fd = -1};
    ASSERT_EQ(FIRC_OK, firc_ready_fd_init(&ready, p[1]));
    firc_ready_fd_close(&ready);
    char buf[4];
    ASSERT_EQ(0, read(p[0], buf, sizeof(buf)));
    ASSERT_EQ(-1, fcntl(p[1], F_GETFD));
    ASSERT_EQ(EBADF, errno);
    close(p[0]);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv)
{
    GREATEST_MAIN_BEGIN();
    RUN_TEST(parse_accepts_only_plain_decimal_numbers);
    RUN_TEST(init_owns_descriptor_with_cloexec_and_nonblocking);
    RUN_TEST(init_rejects_standard_closed_and_read_only_descriptors);
    RUN_TEST(signal_writes_exactly_one_byte_then_closes);
    RUN_TEST(signal_does_not_block_when_the_pipe_is_full);
    RUN_TEST(signal_with_closed_reader_does_not_die_from_sigpipe);
    RUN_TEST(close_without_signal_leaves_no_byte);
    GREATEST_MAIN_END();
}
