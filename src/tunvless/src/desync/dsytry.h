#ifndef STEER_DSYTRY_H
#define STEER_DSYTRY_H
#include <stddef.h>
#include <stdint.h>

#include "dsyqplay.h"
#include "dsyquic.h"
#include "dsywait.h"

struct dsyl_hello;
struct dsy_profile;
struct dsy_dialed;

#define DSYT_TRIAL_MS 5000

struct dsyt_qprobe {
    struct dsy_qinit qi;
    uint8_t init[2][1200];
    size_t init_n[2];
    struct dsy_qplan plan;
    uint8_t rx[2048];
};

int dsyt_dial(int stop_fd, int udp, const uint8_t addr[4], uint16_t port, int read_ttl,
              const struct dsy_profile *prof, uint32_t mark, const uint8_t *hello, size_t n, struct dsy_dialed *at, int *fd_out);
int dsyt_send_all(int stop_fd, int fd, const uint8_t *p, size_t n);
int dsyt_reply(int stop_fd, int fd, const struct dsyl_hello *h, const struct dsy_profile *played, const char **reason);
int dsyt_qplay(int fd, uint32_t mark, struct dsyt_qprobe *b, int slot, const struct dsy_profile *own);
int dsyt_qreply(int stop_fd, int fd, struct dsyt_qprobe *b, const char **reason);

#endif
