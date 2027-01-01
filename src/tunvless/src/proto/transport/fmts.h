#ifndef TUNVLESS_FMTS_H
#define TUNVLESS_FMTS_H
#include <stddef.h>
#include <stdint.h>
#include "fmask.h"
#include "fmlink.h"

#define TS_GRIDS 288
#define TS_QUADS 1072
#define TS_HELLO 64

enum { TS_UP, TS_DOWN };

struct ts_base { uint32_t grid[TS_GRIDS]; uint8_t cls[TS_GRIDS]; uint16_t off[13]; uint16_t quad[TS_QUADS]; };
struct ts_stream { uint8_t k[32], b[32]; uint32_t ctr; uint8_t off, fail; };
struct ts_padder { int64_t due, inv; uint32_t u, rate; };

struct ts_enc {
    struct ts_stream s;
    struct ts_padder pd;
    uint64_t r;
    uint8_t key[16], hello[TS_HELLO];
    uint16_t grid[TS_GRIDS], sym[256], pool[768], pads;
    uint16_t left;
    uint8_t sent, low, dir, oom;
};

struct ts_dec {
    struct ts_stream s;
    uint8_t key[16], hello[TS_HELLO];
    uint16_t grid[TS_GRIDS];
    int16_t byte[1024];
    uint32_t mask, val;
    uint16_t left;
    uint8_t got, hints, low, dir, carry_n, held_n, carry[4], held[4];
    const char *bad;
};

const struct ts_base *ts_base(void);
void ts_stream_init(struct ts_stream *s, const uint8_t *key, size_t n, const char *label);
uint32_t ts_draw(struct ts_stream *s, uint32_t n);
void ts_perm(struct ts_stream *s, uint16_t p[TS_GRIDS]);

int  ts_enc_init(struct ts_enc *e, const struct fm_ts *c, int dir);
int  ts_send(struct ts_enc *e, const unsigned char *d, size_t n, fm_emit_fn emit, void *arg);
int  ts_dec_init(struct ts_dec *d, const struct fm_ts *c, int dir);
long ts_recv(struct ts_dec *d, unsigned char *b, size_t n, size_t cap);

#endif
