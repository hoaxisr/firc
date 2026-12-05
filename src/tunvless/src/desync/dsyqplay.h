#ifndef STEER_DSYQPLAY_H
#define STEER_DSYQPLAY_H
#include <stddef.h>
#include <stdint.h>

#include "dsyqgold.h"

#define DSYQ_HELD_MAX 4

struct dsy_qdgram {
    const uint8_t *p;
    size_t n;
    uint8_t ttl;
};

struct dsy_qplan {
    uint8_t store[32768];
    struct dsy_qdgram d[24];
    int nd;
};

int dsyq_plan(const struct dsy_qprofile *pr, const uint8_t *const *held, const size_t *held_n, int nheld, int sock_ttl,
              int mtu, struct dsy_qplan *out);

#endif
