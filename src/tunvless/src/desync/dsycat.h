#ifndef STEER_DSYCAT_H
#define STEER_DSYCAT_H
#include <stdint.h>
#include "dsygolden.h"
#include "dsymem.h"

#define DSYCAT_MAX_ATTEMPTS 3

struct dsy_cat {
    struct dsy_mem *mem;
    enum dsy_proto proto;
    char sni[256];
    uint8_t order[DSY_MEM_MAX];
    int n, cur, attempts, tried;
    int probe;
};

void dsycat_begin(struct dsy_cat *c, struct dsy_mem *mem, enum dsy_proto proto, const char *sni, uint64_t now_s);
void dsycat_pin(struct dsy_cat *c, enum dsy_proto proto, const char *sni, uint8_t slot);
int dsycat_next(struct dsy_cat *c, struct dsy_profile *out);
int dsycat_qnext(struct dsy_cat *c, int *slot);
void dsycat_verdict(struct dsy_cat *c, int success, uint32_t latency_ms, const char *reason, uint64_t now_s);
void dsycat_end(struct dsy_cat *c);
void dsycat_front(struct dsy_cat *c, uint8_t id);
const char *dsycat_dial_reason(int err);
const char *dsycat_open_reason(const struct dsy_profile *p, int err);

#endif
