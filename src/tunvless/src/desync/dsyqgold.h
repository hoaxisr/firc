#ifndef STEER_DSYQGOLD_H
#define STEER_DSYQGOLD_H
#include <stdint.h>

#include "dsystage.h"

#define DSY_QROWS 24
#define DSY_QCAT_MAX (DSY_QROWS + 1)
#define DSYQ_DECOY "www.google.com"

enum dsy_qfake { QF_NONE, QF_GEN, QF_SNI };

struct dsy_qprofile {
    uint8_t id;
    enum dsy_qfake fake;
    uint8_t fake_ttl;
    uint8_t repeats;
    uint8_t out_range;
    uint16_t resize;
    char split[24];
    uint8_t order;
};

int dsy_qgolden(int id, struct dsy_qprofile *out);
const struct dsy_profile *dsy_qbuiltin(int id);

#endif
