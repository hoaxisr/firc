#ifndef STEER_DSYPLAN_H
#define STEER_DSYPLAN_H
#include <stddef.h>
#include <stdint.h>

#include "dsygolden.h"
#include "dsyhello.h"
#include "dsystage.h"

#define DSY_ENOHOST (-2)
#define DSY_ESKIP (-4)
#define DSY_ESPOILED (-5)
#define DSY_ELATE (-6)
#define DSY_ENOTTL (-8)

#define DSY_HELLO_MAX 8192
#define DSY_PKTS_MAX 64
#define DSY_SERVER_WINDOW 1000000
#define DSY_BUF 32768
#define DSY_FRAMES_MAX 300
#define DSY_BYTES_MAX (128 * 1024)

enum dsy_skip {
    DSY_SKIP_NONE,
    DSY_SKIP_SEGMENTS,
    DSY_SKIP_BUFFER,
    DSY_SKIP_SYSTEM,
    DSY_SKIP_FRAMES,
    DSY_SKIP_SPOILED,
    DSY_SKIP_LOST,
};

struct dsy_pkt {
    uint32_t off;
    uint16_t len;
    uint16_t data;
    uint8_t stage;
    int32_t seq_delta, ts_delta;
    uint8_t md5, ts_up, ip_id;
    struct dsy_odd odd;
    uint16_t rep, urgent;
};

struct dsy_plan {
    struct dsy_pkt pkt[DSY_PKTS_MAX];
    int n;
    uint8_t dropped, skip, nshared, oob;
    struct {
        uint16_t share;
        uint16_t at, n;
    } shared[3 * DSY_STAGES];
    uint8_t buf[DSY_BUF];
    size_t used;
};

struct dsy_delivery {
    enum dsy_skip skip;
    int stage, whole, bare;
    uint32_t at, reach;
};

const char *dsy_odd_name(const struct dsy_odd *o);
int dsy_pkt_bare(const struct dsy_pkt *k);
int dsy_odd_dropped(const struct dsy_odd *o);
int dsy_in_handshake(const struct dsy_stage *s);
int dsy_own_handshake(const struct dsy_profile *p);
int dsy_warms(const struct dsy_profile *p);
void dsy_warmed(const struct dsy_profile *p, struct dsy_profile *out);
int dsy_plan_build(const struct dsy_hello *h, const struct dsy_profile *p, struct dsy_plan *out);
uint16_t dsy_seg(uint32_t snd_mss, const struct dsy_pkt *p);
int dsy_plan_deliver(const struct dsy_plan *p, const struct dsy_hello *h, uint32_t snd_mss, int ts_ok, uint32_t waited, struct dsy_delivery *out);

#endif
