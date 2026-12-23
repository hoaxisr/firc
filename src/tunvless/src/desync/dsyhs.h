#ifndef STEER_DSYHS_H
#define STEER_DSYHS_H
#include <stddef.h>
#include <stdint.h>

#include "dsyframe.h"
#include "dsyttl.h"

#define DSYHS_MS 3000

int dsyhs_syns(const struct dsy_profile *p, const struct dsy_tuple *t, const struct dsy_sink *to);
int dsyhs_first_ack(const struct dsy_profile *p, int ttl, struct dsy_dialed *at);
int dsyhs_connect(int stop_fd, int fd, const struct dsy_profile *p, const uint8_t addr[4], uint16_t port,
                  int (*prepare)(int fd), int ms, struct dsy_dialed *at);

#endif
