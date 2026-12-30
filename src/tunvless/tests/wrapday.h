#ifndef WRAPDAY_H
#define WRAPDAY_H
#include <stdint.h>
#include <time.h>

#define T_DAY 20817

static uint32_t g_day = T_DAY;

time_t __wrap_time(time_t *t);
time_t __wrap_time(time_t *t) {
    time_t v = (time_t)g_day * 86400 + 3600;
    if (t) *t = v;
    return v;
}

time_t __wrap___time64(time_t *t);
time_t __wrap___time64(time_t *t) { return __wrap_time(t); }

#endif
