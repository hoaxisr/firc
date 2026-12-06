#ifndef STEER_DSYLEARN_H
#define STEER_DSYLEARN_H
#include <stddef.h>
#include <stdint.h>

#include "dsymem.h"

void dsylearn_start(struct dsy_mem *mem, uint32_t mark);
void dsylearn_stop(void);
void dsylearn_submit(enum dsy_proto proto, const char *sni, const uint8_t *addr, uint16_t port,
                     const uint8_t *const *data, const size_t *len, int n);

#endif
