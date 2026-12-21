#ifndef FIRC_READY_FD_H
#define FIRC_READY_FD_H

#include "firc/err.h"

typedef struct firc_ready_fd {
    int fd;
} firc_ready_fd_t;

firc_err_t firc_ready_fd_parse(const char *text, int *fd_out);

firc_err_t firc_ready_fd_init(firc_ready_fd_t *ready, int fd);

firc_err_t firc_ready_fd_signal(firc_ready_fd_t *ready);

void firc_ready_fd_close(firc_ready_fd_t *ready);

#endif
