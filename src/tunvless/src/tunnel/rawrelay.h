/* One loop owns these pipes and both directions of each raw socket pair. */
#ifndef STEER_RAWRELAY_H
#define STEER_RAWRELAY_H
#include <stddef.h>
#include <stdint.h>

#define RAW_PIPES 8
#define RAW_COPY_CHUNK 8192

struct raw_pipe {
    int fd[2];
    uint8_t open, busy;
};

struct raw_pool {
    struct raw_pipe pipes[RAW_PIPES];
    uint64_t retry_ms, copy_until_ms;
    unsigned limit;
};

struct raw_leg {
    unsigned char *tail;
    unsigned pipe_n;
    uint16_t tail_off, tail_n;
    uint8_t pipe;               /* 1-based, zero means none */
    uint8_t copy_only;
};

enum raw_result { RAW_WAIT, RAW_EOF, RAW_READ_ERR, RAW_WRITE_ERR, RAW_LOCAL_ERR };
struct raw_moved {
    size_t total, spliced;
};

static inline int raw_pending(const struct raw_leg *leg) {
    return leg->pipe_n || leg->tail_n;
}

/* Drive one direction for up to budget bytes. On RAW_WAIT, wait for the output
 * socket if raw_pending, otherwise the input socket. Both sockets must be
 * nonblocking for splice except temporary_fd, whose flags are saved and restored
 * for this call. Copying is nonblocking regardless of the descriptor flags. */
enum raw_result raw_pump(struct raw_pool *pool, struct raw_leg *leg, int src, int dst,
                         int temporary_fd, uint64_t now_ms, size_t budget,
                         unsigned char scratch[RAW_COPY_CHUNK], struct raw_moved *moved);
void raw_leg_close(struct raw_pool *pool, struct raw_leg *leg);
void raw_pool_close(struct raw_pool *pool);
int raw_fd_nonblock(int fd);

#endif
