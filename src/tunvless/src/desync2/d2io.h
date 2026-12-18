#ifndef TUNVLESS_DESYNC2_D2IO_H
#define TUNVLESS_DESYNC2_D2IO_H

#include <stddef.h>
#include <sys/socket.h>
#include <sys/types.h>

/*
 * Minimal injectable transport/socket I/O seam.  Production uses d2_io_sys;
 * tests provide deterministic ops.  The layer contains no event loop, retry
 * or timer logic.  read/close are the bootstrap registry transport; send,
 * recv, shutdown and socket options are the PR-4 flow engine seam.  Raw
 * sendto/socket/repair options will extend this seam in PR-5.
 */
typedef struct d2_io_ops {
    ssize_t (*read)(int fd, void *buf, size_t cap);
    int (*close)(int fd);
    ssize_t (*send)(int fd, const void *buf, size_t len, int flags);
    ssize_t (*recv)(int fd, void *buf, size_t len, int flags);
    int (*shutdown)(int fd, int how);
    int (*setsockopt)(int fd, int level, int optname, const void *optval, socklen_t optlen);
    int (*getsockopt)(int fd, int level, int optname, void *optval, socklen_t *optlen);
} d2_io_ops_t;

extern const d2_io_ops_t d2_io_sys;

#endif /* TUNVLESS_DESYNC2_D2IO_H */
