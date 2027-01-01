#ifndef TUNVLESS_WSINFL_H
#define TUNVLESS_WSINFL_H
#include <stddef.h>

struct wsinfl;

struct wsinfl *wsinfl_new(void);
void wsinfl_free(struct wsinfl *w);
int wsinfl_begin(struct wsinfl *w);
int wsinfl_run(struct wsinfl *w, const unsigned char *in, size_t n, size_t *used,
               unsigned char *out, size_t cap, size_t *out_n);
int wsinfl_finish(struct wsinfl *w, unsigned char *out, size_t cap, size_t *out_n);

#endif
