#ifndef STEER_TESTS_DSY_STAGE_H
#define STEER_TESTS_DSY_STAGE_H

#include <stdlib.h>
#include <string.h>

#include "../src/desync/dsystage.h"

static inline int dsy_test_stage(const char *arg, const char *init, struct dsy_stage *s) {
    const struct dsy_say quiet = {0};
    struct dsy_defs d = {0};
    int r = init ? dsy_define_lua(&d, init, 0, &quiet) : 0;
    if (!r) r = dsy_parse_stage(&d, DSY_TCP, arg + strlen("--lua-desync="), s, &quiet);
    free(d.v);
    return r;
}

#endif
