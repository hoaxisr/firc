#ifndef STEER_UA_H
#define STEER_UA_H
#include <stdint.h>

#define UA_DAY_FLOOR 20817

struct ua_set {
    char chrome[128], ch_chrome[128];
    char edge[152], ch_edge[128];
    char firefox[96], safari[136], curl[24];
};

uint32_t ua_day(void);
const struct ua_set *ua_get(uint32_t day);

#endif
