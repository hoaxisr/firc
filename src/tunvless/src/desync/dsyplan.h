#ifndef STEER_DSYPLAN_H
#define STEER_DSYPLAN_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"
#include "dsyhello.h"

#define DSY_ENOHOST (-2)
#define DSY_ESKIP (-4)

struct dsy_pkt {
    uint32_t off;
    uint16_t len;
    uint16_t data;
    uint16_t ovl;
    uint8_t fake;
    int32_t seq_delta, ts_delta;
    uint8_t md5;
    uint16_t rep;
};

struct dsy_plan {
    struct dsy_pkt pkt[64];
    int n;
    uint8_t dropped;
    uint8_t buf[8192];
    size_t used;
};

int dsy_plan_build(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *out);
int dsy_plan_covered_at(const struct dsy_plan *p, const struct dsy_hello *h);

#endif
