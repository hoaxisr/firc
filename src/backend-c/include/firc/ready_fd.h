#ifndef FIRC_READY_FD_H
#define FIRC_READY_FD_H

#include "firc/err.h"

/* The inherited readiness channel requested with --ready-fd <fd>.
 * The descriptor is owned by this object from init until signal or close. */
typedef struct firc_ready_fd {
    int fd;
} firc_ready_fd_t;

/* Parses a plain decimal descriptor number: digits only, no sign or spaces. */
firc_err_t firc_ready_fd_parse(const char *text, int *fd_out);

/* Takes ownership of an inherited descriptor >= 3: checks that it is open and writable, sets
 * FD_CLOEXEC and O_NONBLOCK. On failure an open descriptor is closed and ready stays empty. */
firc_err_t firc_ready_fd_init(firc_ready_fd_t *ready, int fd);

/* Writes the single readiness byte '1' without blocking or dying on SIGPIPE, then closes the
 * descriptor. On write failure the descriptor is still closed. FIRC_ERR_CLOSED if already closed. */
firc_err_t firc_ready_fd_signal(firc_ready_fd_t *ready);

/* Closes the descriptor without reporting readiness; safe on an empty or closed descriptor. */
void firc_ready_fd_close(firc_ready_fd_t *ready);

#endif
