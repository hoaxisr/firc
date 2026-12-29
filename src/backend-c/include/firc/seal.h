#ifndef FIRC_SEAL_H
#define FIRC_SEAL_H

#include "firc/err.h"
#include "firc/iptables.h"

#define FIRC_SEAL_GUARD_SUFFIX "GUARD"

firc_err_t firc_seal_build_rules(firc_ipt_t *ipt);

#endif
