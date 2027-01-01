#ifndef TUNVLESS_HY2GECKO_H
#define TUNVLESS_HY2GECKO_H
#include <stddef.h>
#include <stdint.h>

#include "hy2wire.h"

#define HY2_GECKO_PARTS 8
#define HY2_GECKO_OPEN 8
#define HY2_GECKO_TTL_MS 8000
#define HY2_GECKO_MSG_MAX 2048

struct hy2_gecko_msg {
    uint64_t born;
    uint8_t *part[HY2_GECKO_PARTS];
    uint16_t len[HY2_GECKO_PARTS];
    uint16_t sum;
    uint8_t id, total, have;
};

struct hy2_gecko_rx {
    struct hy2_gecko_msg m[HY2_GECKO_OPEN];
    unsigned open;
};

struct hy2_gecko {
    struct hy2_gecko_rx rx;
    uint16_t min, max;
    uint8_t msg;
};

size_t hy2_gecko_frame(uint8_t *out, size_t cap, uint8_t msg, unsigned idx, unsigned total, uint16_t pad, const uint8_t *chunk, size_t n);
size_t hy2_gecko_accept(struct hy2_gecko_rx *r, uint64_t now_ms, const uint8_t *in, size_t n, uint8_t *out, size_t cap);
void hy2_gecko_expire(struct hy2_gecko_rx *r, uint64_t now_ms);
void hy2_gecko_clear(struct hy2_gecko_rx *r);
size_t hy2_gecko_cut(struct hy2_gecko *g, const struct hy2_salamander *s, const uint8_t *src, size_t n, uint8_t *dst, size_t cap,
                     size_t lens[HY2_GECKO_PARTS]);

#endif
