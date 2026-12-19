#ifndef TUNVLESS_NGCC_H
#define TUNVLESS_NGCC_H
#include <stdint.h>

#include <ngtcp2/ngtcp2.h>
#include "ngtcp2_cc.h"

#define NGCC_BBR_STANDARD     0
#define NGCC_BBR_CONSERVATIVE 1
#define NGCC_BBR_AGGRESSIVE   2
enum {
    NGCC_BBR_TUNE_STARTUP_GAIN, NGCC_BBR_TUNE_CWND_GAIN, NGCC_BBR_TUNE_BETA, NGCC_BBR_TUNE_LOSS_THRESH,
    NGCC_BBR_TUNE_HEADROOM, NGCC_BBR_TUNE_MAX_DRAIN, NGCC_BBR_TUNE_FULL_BW_COUNT,
    NGCC_BBR_TUNE_FULL_BW_GROWTH, NGCC_BBR_TUNE_PROBE_UP_PACING, NGCC_BBR_TUNE_PROBE_UP_CWND,
    NGCC_BBR_TUNE_N
};

struct ngcc_tally {
    uint64_t sent, lost;
    uint8_t bbr_profile;
    /* Per-connection original BBR callbacks wrapped by ngcc_bbr_blind(). Global pointers let a
     * newly opened connection replace the callbacks used by every older connection. */
    ngtcp2_cc_on_pkt_lost bbr_lost;
    ngtcp2_cc_on_ack_recv bbr_ack;
    ngtcp2_cc_on_pkt_sent bbr_sent;
};

int ngcc_brutal(ngtcp2_conn *conn, uint64_t bps, int no_comp, ngtcp2_tstamp ts);
uint32_t ngcc_brutal_ack_q16(const ngtcp2_conn *conn);
int ngcc_brutal_no_comp(const ngtcp2_conn *conn);
uint64_t ngcc_pacing_bps(const ngtcp2_conn *conn);
uint64_t ngcc_delivered(const ngtcp2_conn *conn);
const char *ngcc_bbr_state(const ngtcp2_conn *conn, uint64_t *bw);
int ngcc_initcwnd(ngtcp2_conn *conn, uint64_t packets, ngtcp2_tstamp ts, unsigned bbr_profile);
int ngcc_bbr_blind(ngtcp2_conn *conn);
unsigned ngcc_bbr_tuning(unsigned profile, unsigned knob);
int ngcc_bbr_custom_installed(const ngtcp2_conn *conn);
#ifdef QC_WITH_SERVER
struct ngcc_bbr_view {
    uint64_t longterm, bw_lo, inflight_lo, loss_round_delivered;
    unsigned probe_up_rounds;
    int too_high, loss_in_round, full_bw, startup, drain, down;
};
int ngcc_bbr_view(const ngtcp2_conn *conn, struct ngcc_bbr_view *v);
int ngcc_bbr_poke(ngtcp2_conn *conn, uint64_t longterm, int loss_in_round, uint64_t loss_round_delivered, int drain);
int ngcc_bbr_poke_probe(ngtcp2_conn *conn);
#endif

#endif
