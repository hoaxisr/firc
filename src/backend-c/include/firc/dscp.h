#ifndef FIRC_DSCP_H
#define FIRC_DSCP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "firc/err.h"
#include "firc/iptables.h"
#include "firc/ipset_to_link.h"

#define FIRC_DSCP_CHAIN_SUFFIX "DSCP"

typedef struct {
    const char *chain;
    uint32_t mark;
    bool with_devices;
    uint64_t values;
} firc_dscp_group_t;

firc_err_t firc_dscp_build_rules(firc_ipt_t *ipt, const firc_dscp_group_t *g, size_t n, const firc_nf_wans_t *wans,
                                 const firc_nf_nets_t *nets);
firc_err_t firc_dscp_build_guard(firc_ipt_t *ipt, const char *chain, uint64_t values, const firc_nf_nets_t *nets);

#endif
