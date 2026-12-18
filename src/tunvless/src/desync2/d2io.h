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
 *
 * Mandatory ops:
 *  - d2_registry_load_fd_ops requires non-NULL read and close (NULL io selects
 *    d2_io_sys); other ops may be NULL for registry-only callers.
 *  - d2_attempt_open requires a non-NULL io table with send, recv, close,
 *    shutdown and setsockopt all present, rejecting missing ops with
 *    D2_ERR_INVAL.  shutdown backs finish(SHUT_WR); setsockopt backs the
 *    post-commit SO_LINGER{1,0} abortive RST close (it is never optional and
 *    never degrades to a normal close); send/recv back plan writes, relay and
 *    relay_send/relay_recv.  read and getsockopt are not used by the flow
 *    engine.
 */
typedef struct d2_io_ops {
    ssize_t (*read)(int fd, void *buf, size_t cap);       /* registry load only */
    int (*close)(int fd);                                 /* mandatory */
    ssize_t (*send)(int fd, const void *buf, size_t len, int flags); /* mandatory */
    ssize_t (*recv)(int fd, void *buf, size_t len, int flags);       /* mandatory */
    int (*shutdown)(int fd, int how);                     /* mandatory */
    int (*setsockopt)(int fd, int level, int optname, const void *optval, socklen_t optlen);
                                                          /* mandatory (RST linger) */
    int (*getsockopt)(int fd, int level, int optname, void *optval, socklen_t *optlen);
                                                          /* optional / unused PR-4 */
} d2_io_ops_t;

extern const d2_io_ops_t d2_io_sys;

#endif /* TUNVLESS_DESYNC2_D2IO_H */
