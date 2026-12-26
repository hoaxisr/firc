#ifndef STEER_DSYTTL_H
#define STEER_DSYTTL_H
#include <stdint.h>

#include "dsyplan.h"

struct dsy_dialed {
    uint32_t connected, tsecr;
    uint8_t ttl, own_ttl, ack_ttl, alive;
    uint16_t window;
};

int dsyttl_wanted(const struct dsy_profile *p);
uint8_t dsyttl_auto(uint8_t in, const struct dsy_odd *o);
int dsyttl_settle(struct dsy_plan *plan, const struct dsy_hello *h, uint8_t in);
int dsyttl_open(int (*prepare)(int fd), const uint8_t addr[4], uint16_t port);
void dsyttl_read(int raw, int fd, struct dsy_dialed *out);

#endif
