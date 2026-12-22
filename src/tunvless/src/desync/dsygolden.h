#ifndef STEER_DSYGOLDEN_H
#define STEER_DSYGOLDEN_H
#include "dsystage.h"

#define DSY_GOLDEN_N 45
#define DSY_SILVER_N 16
#define DSY_BUILTIN_N (DSY_GOLDEN_N + DSY_SILVER_N)

int dsy_golden(int number, struct dsy_profile *p);

#endif
