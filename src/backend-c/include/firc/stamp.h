#ifndef FIRC_STAMP_H
#define FIRC_STAMP_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define FIRC_STAMP_START UINT64_C(0xcbf29ce484222325)

static inline uint64_t firc_stamp_bytes(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++) {
        h = (h ^ b[i]) * UINT64_C(0x100000001b3);
    }
    return h;
}

static inline uint64_t firc_stamp_str(uint64_t h, const char *s)
{
    return s != NULL ? firc_stamp_bytes(h, s, strlen(s) + 1) : firc_stamp_bytes(h, "", 1);
}

static inline uint64_t firc_stamp_num(uint64_t h, uint64_t v) { return firc_stamp_bytes(h, &v, sizeof v); }

uint64_t firc_stamp_text(uint64_t h, const char *s);

#endif
