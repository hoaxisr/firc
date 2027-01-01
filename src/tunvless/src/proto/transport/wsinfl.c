#include <stdlib.h>
#include <zlib.h>

#include "wsinfl.h"

struct wsinfl {
    z_stream z;
    unsigned char tail, ended;
};

static const unsigned char MSG_END[9] = { 0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff };

struct wsinfl *wsinfl_new(void) {
    struct wsinfl *w = calloc(1, sizeof(*w));
    if (w && inflateInit2(&w->z, -MAX_WBITS) != Z_OK) {
        free(w);
        return NULL;
    }
    return w;
}

void wsinfl_free(struct wsinfl *w) {
    if (!w) return;
    inflateEnd(&w->z);
    free(w);
}

int wsinfl_begin(struct wsinfl *w) {
    w->tail = w->ended = 0;
    return inflateResetKeep(&w->z) == Z_OK ? 0 : -1;
}

int wsinfl_run(struct wsinfl *w, const unsigned char *in, size_t n, size_t *used,
               unsigned char *out, size_t cap, size_t *out_n) {
    z_stream *z = &w->z;
    *used = n;
    *out_n = 0;
    if (w->ended) return 0;
    z->next_in = (unsigned char *)in;
    z->avail_in = (uInt)n;
    z->next_out = out;
    z->avail_out = (uInt)cap;
    int rc = inflate(z, Z_SYNC_FLUSH);
    *out_n = cap - z->avail_out;
    if (rc == Z_STREAM_END) {
        w->ended = 1;
        return 0;
    }
    *used = n - z->avail_in;
    if (rc != Z_OK && rc != Z_BUF_ERROR) return -1;
    if (!z->avail_out) return 1;
    return z->avail_in ? -1 : 0;
}

int wsinfl_finish(struct wsinfl *w, unsigned char *out, size_t cap, size_t *out_n) {
    size_t used;
    int rc = wsinfl_run(w, MSG_END + w->tail, sizeof(MSG_END) - w->tail, &used, out, cap, out_n);
    w->tail = (unsigned char)(w->tail + used);
    return rc || w->ended ? rc : -1;
}
