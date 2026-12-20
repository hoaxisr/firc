#ifndef TUNVLESS_POOL_QUAL_H
#define TUNVLESS_POOL_QUAL_H
#include <stdint.h>

#define PL_QUAL_WIN          6
#define PL_QUAL_DEMOTE       2
#define PL_QUAL_SPIKE_FACTOR 3

struct pl_qsample {
    uint16_t delay;
    uint8_t bad, hard;
};

struct pl_qual {
    struct pl_qsample s[PL_QUAL_WIN];
    uint8_t count, next, unstable;
    double baseline;
    uint64_t last_at;
};

void pl_qual_record(struct pl_qual *q, int ok, int delay_ms, uint64_t at,
                    int timeout_ms, int tolerance_ms);
int pl_qual_score(const struct pl_qual *q, int fallback_ms);
int pl_qual_severely_unstable(const struct pl_qual *q);

#endif
