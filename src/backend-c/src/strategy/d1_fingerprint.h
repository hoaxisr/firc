#ifndef FIRC_D1_FINGERPRINT_H
#define FIRC_D1_FINGERPRINT_H

#include <stdint.h>

/*
 * Build-time neutral model of a built-in Desync1 strategy.  Neither the slot
 * number nor any display name is part of this model, so the fingerprint is
 * content-addressed by protocol + behavior only.
 */
enum firc_d1_fp_tcp_kind {
    FIRC_D1_FP_FAKE = 1,
    FIRC_D1_FP_MULTISPLIT = 2,
    FIRC_D1_FP_MULTIDISORDER = 3,
    FIRC_D1_FP_HOSTFAKESPLIT = 4
};

enum firc_d1_fp_blob_kind {
    FIRC_D1_FP_BLOB_NONE = 0,
    FIRC_D1_FP_BLOB_FIXED = 1,
    FIRC_D1_FP_BLOB_REASM_DATA = 2
};

struct firc_d1_fp_tcp_stage {
    uint8_t kind;
    uint8_t blob_kind;
    uint32_t blob_len;
    uint8_t blob_digest[32];
    const char *sni;
    const char *pos;
    const char *host;
    int32_t tcp_seq;
    int32_t tcp_ts;
    uint8_t tcp_md5;
    uint8_t nodrop;
    uint8_t seqovl;
    uint8_t repeats;
};

struct firc_d1_fp_tcp {
    uint8_t nstages;
    struct firc_d1_fp_tcp_stage stage[2];
};

enum firc_d1_fp_qfake {
    FIRC_D1_FP_QF_NONE = 0,
    FIRC_D1_FP_QF_GEN = 1,
    FIRC_D1_FP_QF_SNI = 2
};

struct firc_d1_fp_quic {
    uint8_t fake;
    uint8_t fake_ttl;
    uint8_t repeats;
    uint8_t out_range;
    uint16_t resize;
    const char *split;
    uint8_t order;
};

void firc_d1_fp_tcp(const struct firc_d1_fp_tcp *model, uint8_t out[32]);
void firc_d1_fp_quic(const struct firc_d1_fp_quic *model, uint8_t out[32]);
/* protocol bit must be FIRC_PROTO_TCP or FIRC_PROTO_QUIC (included in the hash). */
void firc_d1_fp_noop(uint8_t protocol_bit, uint8_t out[32]);

#endif /* FIRC_D1_FINGERPRINT_H */
