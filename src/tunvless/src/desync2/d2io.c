#include "desync2/d2io.h"

#include <sys/socket.h>
#include <unistd.h>

static ssize_t d2_io_sys_read(int fd, void *buf, size_t cap) {
    return read(fd, buf, cap);
}

static int d2_io_sys_close(int fd) {
    return close(fd);
}

static ssize_t d2_io_sys_send(int fd, const void *buf, size_t len, int flags) {
    return send(fd, buf, len, flags);
}

static ssize_t d2_io_sys_recv(int fd, void *buf, size_t len, int flags) {
    return recv(fd, buf, len, flags);
}

static int d2_io_sys_shutdown(int fd, int how) {
    return shutdown(fd, how);
}

static int d2_io_sys_setsockopt(int fd, int level, int optname, const void *optval,
                                socklen_t optlen) {
    return setsockopt(fd, level, optname, optval, optlen);
}

static int d2_io_sys_getsockopt(int fd, int level, int optname, void *optval,
                                socklen_t *optlen) {
    return getsockopt(fd, level, optname, optval, optlen);
}

const d2_io_ops_t d2_io_sys = {
    .read = d2_io_sys_read,
    .close = d2_io_sys_close,
    .send = d2_io_sys_send,
    .recv = d2_io_sys_recv,
    .shutdown = d2_io_sys_shutdown,
    .setsockopt = d2_io_sys_setsockopt,
    .getsockopt = d2_io_sys_getsockopt,
};
