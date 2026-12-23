#ifndef STEER_DSYHELLO_H
#define STEER_DSYHELLO_H
#include <stddef.h>
#include <stdint.h>

#define DSY_ANSWER_MAX 96

struct dsy_hello {
    const uint8_t *b;
    size_t n;
    size_t end;
    size_t host, host_end, sniext, extlen, sld, mid, endsld;
    int has_host;
};

int dsy_hello_parse(const uint8_t *b, size_t n, struct dsy_hello *h);
int dsy_hello_answered(const uint8_t *hello, size_t hn, const uint8_t *answer, size_t n);
int dsy_answer_provable(const uint8_t *answer, size_t n);
int dsy_hello_parse_hs(const uint8_t *hs, size_t n, struct dsy_hello *out);
void dsy_hello_host(struct dsy_hello *h, const uint8_t *b, const uint16_t *wire, size_t s, size_t n);
int dsy_pos(const struct dsy_hello *h, const char *token, size_t *out);
size_t dsy_cuts(const struct dsy_hello *h, const char *spec, size_t *cuts, size_t max);

#endif
