#ifndef STEER_DSYFLOW_H
#define STEER_DSYFLOW_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"
#include "dsyttl.h"

#define DSY_ENOTS (-3)
#define DSY_ELOCAL (-7)

static inline int dsy_play_skipped(int rc) { return rc < -1 && rc != DSY_ELOCAL; }

uint32_t dsy_clock(int fd);
int dsy_repair_off(int fd);
int dsy_play(int fd, uint32_t mark, const struct dsy_dialed *at, const uint8_t *flight, size_t n, const struct dsy_profile *p);

#endif
