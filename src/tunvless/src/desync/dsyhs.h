#ifndef STEER_DSYHS_H
#define STEER_DSYHS_H
#include <stddef.h>
#include <stdint.h>

#include "dsyframe.h"
#include "dsyttl.h"

#define DSYHS_MS 3000
#define DSYHS_WARM_MS 8000
#define DSYHS_WARM_LEAST_MS 2500

int dsyhs_syns(const struct dsy_profile *p, const struct dsy_tuple *t, const struct dsy_sink *to);
int dsyhs_first_ack(const struct dsy_profile *p, int ttl, struct dsy_dialed *at);
int dsyhs_connect(int stop_fd, int fd, const struct dsy_profile *p, const uint8_t addr[4], uint16_t port,
                  int (*prepare)(int fd), int ms, struct dsy_dialed *at);
int dsyhs_warm(int stop_fd, const struct dsy_profile *p, uint32_t mark, const uint8_t addr[4], uint16_t port,
               const uint8_t *hello, size_t n, int (*prepare)(int fd), int ms, struct dsy_dialed *at, int *fd);

#endif
