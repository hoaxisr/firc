#ifndef STEER_DSYDESC_H
#define STEER_DSYDESC_H
#include <stddef.h>

#include "dsyqgold.h"
#include "dsystage.h"

#define DSY_PARTS_MAX (3 * DSY_STAGES)

struct dsy_part {
    char kind[16];
    char arg[96];
};

int dsy_describe(const struct dsy_profile *p, struct dsy_part *out, size_t cap);
int dsy_qdescribe(const struct dsy_qprofile *q, struct dsy_part *out, size_t cap);

#endif
