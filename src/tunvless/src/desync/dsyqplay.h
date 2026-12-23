#ifndef STEER_DSYQPLAY_H
#define STEER_DSYQPLAY_H
#include <stddef.h>
#include <stdint.h>

#include "dsyqgold.h"

#define DSYQ_HELD_MAX 4
#define DSYQ_DGRAMS_MAX 48

enum dsy_qreal { DSYQ_FAKE, DSYQ_WHOLE, DSYQ_CUT };

struct dsy_qdgram {
    const uint8_t *p;
    size_t n;
    uint16_t rep, frag;
    uint8_t ttl, disorder, of;
    enum dsy_qreal real;
};

struct dsy_qplan {
    uint8_t store[32768];
    struct dsy_qdgram d[DSYQ_DGRAMS_MAX];
    int nd;
};

int dsyq_plan(const struct dsy_qprofile *pr, const uint8_t *const *held, const size_t *held_n, int nheld, int sock_ttl,
              int mtu, struct dsy_qplan *out);

int dsyq_slot_plan(int slot, const uint8_t *const *held, const size_t *held_n, int nheld, int sock_ttl, int mtu,
                   struct dsy_qplan *out);

#endif
