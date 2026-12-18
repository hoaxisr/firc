#include "desync2/d2io.h"

#include <unistd.h>

static ssize_t d2_io_sys_read(int fd, void *buf, size_t cap) {
    return read(fd, buf, cap);
}

static int d2_io_sys_close(int fd) {
    return close(fd);
}

const d2_io_ops_t d2_io_sys = {
    d2_io_sys_read,
    d2_io_sys_close,
};
