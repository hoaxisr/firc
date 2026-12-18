#ifndef TUNVLESS_DESYNC2_D2IO_H
#define TUNVLESS_DESYNC2_D2IO_H

#include <stddef.h>
#include <sys/types.h>

/*
 * Minimal injectable transport I/O seam for the Desync2 bootstrap registry.
 * Production uses d2_io_sys; tests may provide deterministic read/close ops.
 * The layer is intentionally tiny and contains no event loop or retry logic.
 */
typedef struct d2_io_ops {
    ssize_t (*read)(int fd, void *buf, size_t cap);
    int (*close)(int fd);
} d2_io_ops_t;

extern const d2_io_ops_t d2_io_sys;

#endif /* TUNVLESS_DESYNC2_D2IO_H */
