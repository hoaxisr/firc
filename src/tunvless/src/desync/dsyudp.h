#ifndef STEER_DSYUDP_H
#define STEER_DSYUDP_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"
#include "dsyqplay.h"

#define DSY_UDP_MSS 1472

#define DSY_UDP_NOROOM (-2)

int dsy_udp_in_range(const struct dsy_range *r, int datagram, uint32_t low, uint32_t high);
int dsy_udp_plan(const struct dsy_profile *p, const uint8_t *const *held, const size_t *held_n, int nheld, int sock_ttl, int mtu,
                 struct dsy_qplan *out);
size_t dsy_udp_fragment(const struct dsy_qdgram *d, int second, uint32_t saddr, uint32_t daddr, uint16_t sport, uint16_t dport,
                        uint16_t id, uint8_t *out);
int dsy_udp_send(int fd, uint32_t mark, const struct dsy_qplan *plan, int sock_ttl);

#endif
