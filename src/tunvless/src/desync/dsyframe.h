#ifndef STEER_DSYFRAME_H
#define STEER_DSYFRAME_H
#include <stddef.h>
#include <stdint.h>

#include "dsyplan.h"

struct dsy_tuple {
    uint32_t saddr, daddr;
    uint16_t sport, dport;
    uint32_t snd_nxt, rcv_nxt, tsval;
    uint8_t ts_ok, ttl;
    uint32_t snd_mss;
    uint16_t window, id;
};

size_t dsy_frame(const struct dsy_tuple *t, const struct dsy_pkt *p, const uint8_t *payload, uint16_t len, uint32_t rel, uint8_t *out, size_t cap);
uint16_t dsy_seg(uint32_t snd_mss, const struct dsy_pkt *p);

struct dsy_sink {
    int (*frame)(void *ctx, const uint8_t *b, size_t n);
    int (*hello)(void *ctx);
    void *ctx;
};

int dsy_emit(const struct dsy_tuple *t, const struct dsy_plan *pl, const struct dsy_hello *h, const struct dsy_sink *to);

#endif
