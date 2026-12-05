#ifndef STEER_DSYBLOB_H
#define STEER_DSYBLOB_H
#include <stddef.h>
#include <stdint.h>

#include "dsyhello.h"

extern const uint8_t dsy_fake_default_tls[];
extern const size_t dsy_fake_default_tls_len;

int dsy_blob(const struct dsy_hello *real, const char *blob, const char *sni, uint8_t *out, size_t cap, size_t *n);

#endif
