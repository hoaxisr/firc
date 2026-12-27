#ifndef TUNVLESS_TTDIAL_H
#define TUNVLESS_TTDIAL_H
#include <stdint.h>

#include "dialer.h"
#include "transport.h"

#define TT_EAUTH  (-83)
#define TT_ELINKS (-84)
#define TT_EUDP   (-85)
#define TT_ETIME  (-86)
#define TT_ECHECK (-87)
#define TT_EBACK  (-88)

struct tt_dg;

struct tt_sess {
    struct tt_sess *prev, *next;
    struct xs s;
    struct tt_dg *qh, *qt;
    uint64_t until;
    uint32_t lgen, qbytes;
    int32_t why_rc;
    uint16_t owner, port, sport, wport, qn;
    uint8_t st, li, udp, fin, v6, uend, shared;
    struct udp_snd snd;
    uint8_t dst[16];
    char host[256];
};

extern const struct dialer_ops tt_dialer;
int tt_probe_live(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb);
extern const struct dialer_mux tt_mux;

struct vless_node;
void tt_udp_source(uint32_t v4_be, const unsigned char v6[16]);
int tt_probe_timed(const struct vless_node *n, int timeout_s, char *why, size_t why_n, int *hs, int *ttfb);
int tt_probe6(const struct vless_node *n, int timeout_s, char *why, size_t why_n);
int tt_probe_ping(const struct vless_node *n, int v6, int timeout_s, char *why, size_t why_n, int *hs);

#endif
