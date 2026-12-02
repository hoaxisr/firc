#ifndef TUNVLESS_TTDIAL_H
#define TUNVLESS_TTDIAL_H
#include <stdint.h>

#include "dialer.h"
#include "transport.h"

#define TT_EAUTH  (-83)
#define TT_ELINKS (-84)
#define TT_EUDP   (-85)
#define TT_ETIME  (-86)

struct tt_sess {
    struct tt_sess *prev, *next;
    struct xs s;
    uint64_t until;
    uint32_t lgen;
    int32_t why_rc;
    uint16_t owner, port;
    uint8_t st, li, udp, fin;
    char host[256];
};

extern const struct dialer_ops tt_dialer;
extern const struct dialer_mux tt_mux;

struct vless_node;
int tt_probe_timed(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb);
int tt_probe6(const struct vless_node *n, int timeout_s, char *why, size_t why_n);

#endif
