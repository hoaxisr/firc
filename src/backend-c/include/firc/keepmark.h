#ifndef FIRC_KEEPMARK_H
#define FIRC_KEEPMARK_H

#include "firc/err.h"
#include "firc/iptables.h"

#define FIRC_KEEPMARK_GROUPS_SUFFIX "GROUPS"
#define FIRC_KEEPMARK_CHAIN_SUFFIX "KEEP"
#define FIRC_FIRMWARE_POLICY_CHAIN "_NDM_HOTSPOT_PREROUTING_MANGL"

firc_err_t firc_keepmark_open_groups(firc_ipt_t *ipt);
firc_err_t firc_keepmark_add_group(firc_ipt_t *ipt, const char *group_chain);
firc_err_t firc_keepmark_build_rules(firc_ipt_t *ipt);

#endif
