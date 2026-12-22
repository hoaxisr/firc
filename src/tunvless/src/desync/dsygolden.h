#ifndef STEER_DSYGOLDEN_H
#define STEER_DSYGOLDEN_H
#include <stddef.h>
#include <stdint.h>

#define DSY_GOLDEN_N 45
#define DSY_SILVER_N 16
#define DSY_BUILTIN_N (DSY_GOLDEN_N + DSY_SILVER_N)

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
enum { DSY_INIT_NONE = -1, DSY_INIT_FORM = -2, DSY_INIT_LONG = -3 };
int dsy_init_sni(const char *init, char *sni, size_t cap);
int dsy_parse_stage(const char *arg, const char *init, struct dsy_stage *s);
size_t dsy_stage_canon(const struct dsy_stage *s, char *out, size_t cap);
uint64_t dsy_profile_ident(const struct dsy_profile *p);

#endif
