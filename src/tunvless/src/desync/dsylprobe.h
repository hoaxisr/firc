#ifndef STEER_DSYLPROBE_H
#define STEER_DSYLPROBE_H
#include <stddef.h>
#include <stdint.h>

#include "dsyquic.h"
#include "reality.h"

struct dsyl_hello {
    struct reality_state keys;
    size_t n;
    uint8_t b[4096];
};

int dsyl_tls_hello(const char *sni, struct dsyl_hello *h);
void dsyl_hello_free(struct dsyl_hello *h);
int dsyl_tls_verdict(const uint8_t *hello, size_t hn, const uint8_t *p, size_t n, const char **reason);
int dsyl_quic_initials(const char *sni, struct dsy_qinit *qi, uint8_t out[2][1200], size_t out_n[2]);

#endif
