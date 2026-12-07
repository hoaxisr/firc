#ifndef FIRC_LOCALMARK_H
#define FIRC_LOCALMARK_H

#include "firc/err.h"
#include "firc/iptables.h"

#define FIRC_LOCALMARK_CHAIN_SUFFIX "LOCAL"

firc_err_t firc_localmark_build_rules(firc_ipt_t *ipt, const char *chain_prefix);

#endif
