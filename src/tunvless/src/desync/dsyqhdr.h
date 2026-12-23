#ifndef STEER_DSYQHDR_H
#define STEER_DSYQHDR_H
#include <stddef.h>
#include <stdint.h>

#include "dsyquic.h"

int dsyq_varint(const uint8_t *d, size_t n, size_t *pos, uint64_t *v);
int dsyq_initial_type(uint32_t version);
int dsyq_hdr(const uint8_t *d, size_t n, struct dsy_qinit *out);
int dsyq_is_initial(const uint8_t *d, size_t n);
int dsyq_is_for(const struct dsy_qinit *client, const uint8_t *d, size_t n);

#endif
