#include "firc/ready_fd.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

firc_err_t firc_ready_fd_parse(const char *text, int *fd_out)
{
    if (text == NULL || fd_out == NULL || text[0] == '\0') { return FIRC_ERR_INVAL; }
    int value = 0;
    for (const char *p = text; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') { return FIRC_ERR_INVAL; }
        int digit = *p - '0';
        if (value > (INT_MAX - digit) / 10) { return FIRC_ERR_INVAL; }
        value = value * 10 + digit;
    }
    *fd_out = value;
    return FIRC_OK;
}

static firc_err_t init_failed(int fd, firc_err_t err)
{
    (void)close(fd);
    return err;
}

firc_err_t firc_ready_fd_init(firc_ready_fd_t *ready, int fd)
{
    if (ready == NULL) { return FIRC_ERR_INVAL; }
    ready->fd = -1;
    if (fd < 3) { return FIRC_ERR_INVAL; }

    int fd_flags = fcntl(fd, F_GETFD);
    if (fd_flags < 0) { return firc_err_from_errno(errno); }
    int status_flags = fcntl(fd, F_GETFL);
    if (status_flags < 0) { return init_failed(fd, firc_err_from_errno(errno)); }
    if ((status_flags & O_ACCMODE) == O_RDONLY) { return init_failed(fd, FIRC_ERR_INVAL); }
    if (fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
        return init_failed(fd, firc_err_from_errno(errno));
    }
    if (fcntl(fd, F_SETFL, status_flags | O_NONBLOCK) < 0) {
        return init_failed(fd, firc_err_from_errno(errno));
    }
    ready->fd = fd;
    return FIRC_OK;
}

static ssize_t write_ready_byte(int fd, int *error_out)
{
    sigset_t blocked;
    sigset_t previous;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    int mask_err = pthread_sigmask(SIG_BLOCK, &blocked, &previous);
    if (mask_err != 0) {
        *error_out = mask_err;
        return -1;
    }

    static const unsigned char ready = (unsigned char)'1';
    ssize_t written;
    int write_err = 0;
    for (;;) {
        written = write(fd, &ready, 1);
        if (written >= 0) { break; }
        if (errno != EINTR) {
            write_err = errno;
            break;
        }
    }
    if (written < 0 && write_err == EPIPE) {
        sigset_t pending;
        if (sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1) {
            int received = 0;
            (void)sigwait(&blocked, &received);
        }
    }
    (void)pthread_sigmask(SIG_SETMASK, &previous, NULL);
    *error_out = write_err;
    return written;
}

firc_err_t firc_ready_fd_signal(firc_ready_fd_t *ready)
{
    if (ready == NULL || ready->fd < 0) { return FIRC_ERR_CLOSED; }
    int fd = ready->fd;
    ready->fd = -1;
    int write_error = 0;
    ssize_t written = write_ready_byte(fd, &write_error);
    (void)close(fd);
    if (written == 1) { return FIRC_OK; }
    if (written < 0) { return firc_err_from_errno(write_error); }
    return FIRC_ERR_IO;
}

void firc_ready_fd_close(firc_ready_fd_t *ready)
{
    if (ready == NULL || ready->fd < 0) { return; }
    int fd = ready->fd;
    ready->fd = -1;
    (void)close(fd);
}
