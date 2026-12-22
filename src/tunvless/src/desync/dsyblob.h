#ifndef STEER_DSYBLOB_H
#define STEER_DSYBLOB_H
#include <stddef.h>
#include <stdint.h>

#include "dsyhello.h"

#define DSY_BLOBS_N 47
#define DSY_BLOB_ROOM (-1)
#define DSY_BLOB_SYSTEM (-2)

enum dsy_mod { DSY_RND = 1, DSY_RNDSNI = 2, DSY_DUPSID = 4, DSY_PADENCAP = 8 };

struct dsy_named_blob {
    const char *name;
    const uint8_t *b;
    size_t n;
};

extern const uint8_t dsy_fake_default_tls[680];
extern const struct dsy_named_blob dsy_blobs[DSY_BLOBS_N];
extern const char dsy_alnum[];
extern const char *const dsy_tlds[6];

const struct dsy_named_blob *dsy_blob_find(const char *name);
void dsy_blob_markers(const uint8_t *b, size_t n, struct dsy_hello *h);
int dsy_blob(const struct dsy_hello *real, const char *blob, const char *sni, uint8_t mods, uint8_t *out, size_t cap,
             size_t *n);

#endif
