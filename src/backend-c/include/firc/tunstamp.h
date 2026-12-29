#ifndef FIRC_TUNSTAMP_H
#define FIRC_TUNSTAMP_H

#include <stdint.h>

#include "firc/opkgtun.h"
#include "firc/tunnodes.h"
#include "firc/tunrun.h"
#include "firc/tunsubs.h"
#include "firc/tunsup.h"

uint64_t firc_tunstamp_state(uint64_t h, const firc_tun_state_t *st);
uint64_t firc_tunstamp_router(uint64_t h, const firc_opkgtun_seen_t *r);
uint64_t firc_tunstamp_node(uint64_t h, const firc_tun_node_t *r);
uint64_t firc_tunstamp_check(uint64_t h, const firc_tun_check_t *c);
uint64_t firc_tunstamp_speed(uint64_t h, const firc_tun_speed_t *s);
uint64_t firc_tunstamp_bw(uint64_t h, const firc_tun_bw_state_t *b);
uint64_t firc_tunstamp_sub(uint64_t h, const firc_tun_sub_state_t *s);

#endif
