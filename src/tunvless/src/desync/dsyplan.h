#ifndef STEER_DSYPLAN_H
#define STEER_DSYPLAN_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"
#include "dsyhello.h"

#define DSY_ENOHOST (-2)

struct dsy_pkt {
    uint32_t off;
    uint16_t len;
    uint16_t data;
    uint8_t fake;
    int32_t seq_delta, ts_delta;
    uint8_t md5;
};

struct dsy_plan {
    struct dsy_pkt pkt[64];
    int n;
    uint8_t buf[8192];
    size_t used;
};

int dsy_plan_build(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *out);

#endif
