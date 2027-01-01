#ifndef STEER_HPACK_H
#define STEER_HPACK_H
#include <stddef.h>
#include <stdint.h>

#include "h2.h"

#define HPE_TABLE 4096
#define HPE_ENTS (HPE_TABLE / 32)

struct hpe_ent { uint16_t off, nl, vl; };

struct hpe_style { uint8_t path, all_paths, secrets; };

struct hpe {
    uint32_t max, min, size;
    uint16_t n;
    uint8_t pending;
    struct hpe_style style;
    struct hpe_ent ent[HPE_ENTS];
    unsigned char data[HPE_TABLE];
};

void   hpe_init(struct hpe *e);
void   hpe_set_max(struct hpe *e, uint32_t v);
size_t hpe_bound(const struct h2_field *f, size_t n);
size_t hpe_block(struct hpe *e, const struct h2_field *f, size_t n, unsigned char *out, size_t cap);
size_t hpe_huff_len(const char *s, size_t n);
size_t hpe_huff(unsigned char *out, const char *s, size_t n);
int    hpack_huff_decode(const uint8_t *in, size_t n, uint8_t *out, size_t cap);

#define HPD_MAX 65536
#define HPD_STR 16384

struct hpd {
    uint32_t max, cap, size;
    uint16_t n;
    struct hpe_ent ent[HPD_MAX / 32];
    unsigned char data[HPD_MAX];
};

struct hpd_scratch { unsigned char name[HPD_STR], value[HPD_STR]; };

typedef void (*hpd_fn)(void *arg, const unsigned char *name, size_t nl, const unsigned char *value, size_t vl);

void hpd_init(struct hpd *d, uint32_t max);
int  hpd_block(struct hpd *d, struct hpd_scratch *s, const unsigned char *in, size_t n, hpd_fn fn, void *arg);

#endif
