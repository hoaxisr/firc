#ifndef FIRC_MISROUTED_H
#define FIRC_MISROUTED_H

#include <stdbool.h>
#include <stddef.h>

#include "firc/conntrack.h"
#include "firc/devices.h"
#include "firc/err.h"
#include "firc/fakeip.h"
#include "firc/ifaddr.h"
#include "firc/ipset_to_link.h"
#include "firc/subnet.h"

typedef struct {
    const char *iface;
    uint32_t mark;
    const firc_devsel_t *devices;
    const firc_nf_devices_t *rendered;
    bool unsure;
    bool by_dscp;
    const firc_ipv4_subnet_t *v4;
    size_t n4;
    const firc_ipv6_subnet_t *v6;
    size_t n6;
} firc_misrouted_group_t;

typedef struct {
    const firc_misrouted_group_t *groups;
    size_t n_groups;
    const firc_ifaddr_t *addrs;
    size_t n_addrs;
    const firc_nf_wans_t *wans;
    const firc_nf_nets_t *nets;
    const firc_fakeip_t *pool;
    firc_devsel_policy_fn policy;
    firc_devsel_device_fn device;
    void *ud;
} firc_misrouted_t;

firc_err_t firc_misrouted_sweep(firc_ct_t *ct, const firc_misrouted_t *m, size_t *dropped, size_t *unsure);

#endif
