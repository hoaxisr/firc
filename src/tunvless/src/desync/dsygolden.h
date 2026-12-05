#ifndef STEER_DSYGOLDEN_H
#define STEER_DSYGOLDEN_H
#include <stdint.h>

enum dsy_kind { DSY_FAKE = 1, DSY_MULTISPLIT, DSY_MULTIDISORDER, DSY_HOSTFAKESPLIT };

struct dsy_stage {
    enum dsy_kind kind;
    char blob[24];
    char sni[64];
    char pos[96];
    char host[32];
    int32_t tcp_seq, tcp_ts;
    uint8_t tcp_md5, nodrop;
    uint8_t seqovl, repeats;
};

struct dsy_profile {
    int number;
    uint8_t family;
    uint8_t nstages;
    struct dsy_stage stage[2];
};

int dsy_golden(int number, struct dsy_profile *p);

#endif
