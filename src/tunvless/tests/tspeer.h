#ifndef TUNVLESS_TSPEER_H
#define TUNVLESS_TSPEER_H

#include <string.h>
#include "fmts.h"

static const struct fm_ts *tsp_cfg(const char *json) {
    const struct fm_cfg *c = fm_cfg_get(json);
    return c && c->n == 1 && c->m[0].kind == FM_TSUDOKU ? &c->m[0].u.ts : NULL;
}

struct tsp_out { unsigned char *b; size_t n; };

static int tsp_put(void *arg, const unsigned char *d, size_t n, int64_t gap) {
    struct tsp_out *o = arg;
    (void)gap;
    memcpy(o->b + o->n, d, n);
    o->n += n;
    return 0;
}

static size_t tsp_pack(struct ts_enc *e, const unsigned char *d, size_t n, unsigned char *out) {
    struct tsp_out o = { out, 0 };
    return ts_send(e, d, n, tsp_put, &o) ? 0 : o.n;
}

#endif
